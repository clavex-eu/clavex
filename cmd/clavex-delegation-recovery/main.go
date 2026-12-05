// The self-hosted recovery command consumes independently signed evidence.
// It runs separately from server and never operates the deployment or signs receipts.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

type fence struct {
	Lineage   uuid.UUID `json:"lineage"`
	Epoch     string    `json:"epoch"`
	State     string    `json:"state"`
	ChangedAt time.Time `json:"fence_changed_at"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "recovery blocked:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	options := flag.NewFlagSet("clavex-delegation-recovery", flag.ContinueOnError)
	action := options.String("action", "status", "status, close, quarantine, prepare, reopen")
	pinPath := options.String("pin", "", "external installation pin")
	keyPath := options.String("reviewer-key", "", "external Ed25519 reviewer public key PEM")
	receiptPath := options.String("receipt", "", "reviewer-signed receipt envelope")
	journal := options.String("journal", "", "protected journal outside the restore domain")
	if err := options.Parse(args); err != nil {
		return err
	}
	switch *action {
	case "status", "close", "quarantine", "prepare", "reopen":
	default:
		return errors.New("unknown recovery action")
	}
	if options.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	rawPin, err := readFile(*pinPath, 4096)
	if err != nil {
		return err
	}
	var pin delegation.Gate
	if decode(rawPin, &pin) != nil || pin.InstallationID == uuid.Nil {
		return errors.New("invalid installation pin")
	}
	var signed receipt
	var raw []byte
	var root *os.Root
	if *action != "status" && *action != "close" {
		if !filepath.IsAbs(*journal) {
			return errors.New("absolute external journal directory required")
		}
		root, err = os.OpenRoot(*journal)
		if err != nil {
			return err
		}
		defer root.Close()
		st, err := root.Stat(".")
		if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return errors.New("private external journal directory required")
		}
		pub, err := readFile(*keyPath, 4096)
		if err != nil {
			return err
		}
		raw, err = readFile(*receiptPath, 32768)
		if err != nil {
			return err
		}
		signed, err = readReceipt(raw, pub)
		if err != nil {
			return err
		}
	}
	dsn := os.Getenv("CLAVEX_DELEGATION_OPERATOR_DSN")
	if dsn == "" {
		return errors.New("operator DSN required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("unable to connect using the operator login")
	}
	defer conn.Close(context.Background())
	return transition(ctx, conn, out, *action, pin, signed, raw, root)
}

func transition(ctx context.Context, conn *pgx.Conn, out io.Writer, action string, pin delegation.Gate, signed receipt, raw []byte, root *os.Root) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var admitted bool
	err = tx.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
  AND current_user=session_user
  AND pg_has_role(session_user,'clavex_delegation_operator','MEMBER')
  AND NOT pg_has_role(session_user,'clavex_delegation_runtime','MEMBER')
  AND NOT has_schema_privilege(session_user,'identity','CREATE')
  AND NOT has_table_privilege(session_user,'identity.delegation_fences','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
  FROM pg_catalog.pg_roles WHERE rolname=session_user`).Scan(&admitted)
	if err != nil || !admitted {
		return errors.New("dedicated non-owner delegation operator login required")
	}
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='4s'`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1,0))`, "clavex:delegation:operator:"+pin.InstallationID.String()); err != nil {
		return err
	}
	var f fence
	err = tx.QueryRow(ctx, `SELECT lineage,epoch,state,changed_at FROM identity.delegation_operator_lock($1)`, pin.InstallationID).Scan(&f.Lineage, &f.Epoch, &f.State, &f.ChangedAt)
	if errors.Is(err, pgx.ErrNoRows) && pin.Lineage == uuid.Nil && (action == "status" || action == "prepare") {
		f.State = "UNINITIALISED"
		err = nil
	}
	if err != nil {
		return err
	}
	if f.Lineage != pin.Lineage {
		return errors.New("external pin and SQL lineage differ")
	}
	if action == "status" {
		return json.NewEncoder(out).Encode(f)
	}
	if action == "close" {
		if _, err = tx.Exec(ctx, `SELECT identity.delegation_close($1,$2,$3)`, pin.InstallationID, f.Lineage, f.Epoch); err != nil {
			return err
		}
		if err = tx.Commit(ctx); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "CLOSING: SQL admission closed. External writer and resource isolation must still be verified.")
		return err
	}
	if err = signed.validate(action, pin, f, time.Now().UTC()); err != nil {
		return err
	}
	marker := signed.Marker
	if action == "reopen" {
		if err = tx.QueryRow(ctx, `SELECT redis_marker FROM identity.delegation_fences WHERE installation_id=$1`, pin.InstallationID).Scan(&marker); err != nil {
			return err
		}
		if marker != signed.Marker {
			return errReceipt
		}
	}
	if action == "prepare" || action == "reopen" {
		if err = verifyRedis(ctx, pin.InstallationID, marker); err != nil {
			return err
		}
	}
	if err = signed.validate(action, pin, f, time.Now().UTC()); err != nil {
		return err
	}
	if err = reserve(root, "receipt-"+signed.ID.String()+".json", raw); err != nil {
		return fmt.Errorf("reserve one-use receipt: %w", err)
	}
	audit := map[string]any{"profile": signed.Profile, "receipt_id": signed.ID, "signed_receipt_sha256": delegation.Hash(string(raw)), "all_writers_isolated": true, "restart_blocked": true, "q_release_verified": true, "unknown_writers": false, "barrier_sha256": signed.Barrier, "inventory_sha256": signed.Inventory, "backup_sha256": signed.Backup, "pins_installed": signed.PinsInstalled, "redis_continuity_verified": signed.RedisVerified, "q_resource_verified": signed.ResourceVerified, "resource_evidence_sha256": signed.ResourceEvidence}
	switch action {
	case "prepare":
		if err = reserve(root, "lineage-"+signed.NextLineage.String()+".json", raw); err != nil {
			return fmt.Errorf("reserve fresh lineage: %w", err)
		}
		audit["lineage_record_sha256"] = delegation.Hash(string(raw))
		_, err = tx.Exec(ctx, `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, pin.InstallationID, signed.NextLineage, signed.NextLineage.String(), marker, audit)
	case "quarantine":
		_, err = tx.Exec(ctx, `SELECT identity.delegation_quarantine($1,$2,$3,$4)`, pin.InstallationID, f.Lineage, f.Epoch, audit)
	case "reopen":
		_, err = tx.Exec(ctx, `SELECT identity.delegation_reopen($1,$2,$3,$4)`, pin.InstallationID, f.Lineage, f.Epoch, audit)
	}
	if err != nil {
		return errors.New("SQL transition rejected. Inspect operator status before obtaining a new receipt")
	}
	if err = tx.Commit(ctx); err != nil {
		return errors.New("transition commit unconfirmed. Keep writers isolated and inspect operator status")
	}
	if action == "prepare" {
		return json.NewEncoder(out).Encode(delegation.Gate{Enabled: true, InstallationID: pin.InstallationID, Lineage: signed.NextLineage})
	}
	_, err = fmt.Fprintln(out, action+" committed")
	return err
}

func verifyRedis(ctx context.Context, installation uuid.UUID, marker string) error {
	cfg, err := redis.ParseURL(os.Getenv("CLAVEX_DELEGATION_RECOVERY_REDIS_URL"))
	if err != nil {
		return errors.New("operator Redis URL required")
	}
	expected, nonce, ok := strings.Cut(marker, ":")
	if !ok || len(expected) != 40 || len(nonce) < 32 || len(marker) > 256 {
		return errReceipt
	}
	client := redis.NewClient(cfg)
	defer client.Close()
	info, err := client.Info(ctx, "server").Result()
	if err != nil {
		return errors.New("Redis incarnation could not be verified") //nolint:staticcheck // ST1005: Redis is the proper name of the required dependency.
	}
	var current string
	for _, line := range strings.Split(info, "\n") {
		if value, ok := strings.CutPrefix(line, "run_id:"); ok {
			current = strings.TrimSpace(value)
			break
		}
	}
	observed, err := client.Get(ctx, "delegation:continuity:"+installation.String()).Result()
	if err != nil || expected != current || observed != marker {
		return errors.New("Redis incarnation or installation marker differs") //nolint:staticcheck // ST1005: Redis is the proper name of the required dependency.
	}
	return nil
}
