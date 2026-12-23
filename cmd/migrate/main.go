// cmd/migrate — standalone CLI per la gestione delle migrazioni del database.
//
// Usage:
//
//	migrate [-config config.yaml] <command> [args]
//
// Commands (use plan to inspect provenance; legacy up requires explicit admission):
//
//	up              Applica tutte le migrazioni pending
//	down [N]        Rollback di N step (default 1; -1 = tutto)
//	to <version>    Migra alla versione specificata (up o down)
//	version         Stampa la versione corrente dello schema
//	force <version> Disabled: use verified recover/retry or snapshot
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"os"
	"strconv"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/db"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func main() {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})

	cfgPath := flag.String("config", "config.yaml", "path to config file")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(1)
	}

	if args[0] == "plan" {
		identity, err := db.SelectedMigrationIdentity()
		if err != nil {
			log.Fatal().Err(err).Msg("invalid migration inputs")
		}
		if err = json.NewEncoder(os.Stdout).Encode(identity); err != nil {
			log.Fatal().Err(err).Msg("plan output failed")
		}
		return
	}

	// Override config path via env variable for container convenience.
	if v := os.Getenv("CLAVEX_CONFIG"); v != "" {
		*cfgPath = v
	}

	// If no config file is specified explicitly and CLAVEX_DATABASE_DSN is set,
	// build a minimal config from environment variables only (no file needed).
	var (
		cfg *config.Config
		err error
	)
	if *cfgPath == "config.yaml" && os.Getenv("CLAVEX_DATABASE_DSN") != "" {
		cfg, err = config.LoadFrom("")
	} else {
		cfg, err = config.LoadFrom(*cfgPath)
	}
	if err != nil {
		log.Fatal().Err(err).Msg("failed to load config")
	}

	mgr, err := db.Open(cfg.Database)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to open database")
	}
	defer mgr.Close()

	cmd := args[0]
	cmdArgs := args[1:]

	switch cmd {
	case "recover", "retry":
		if len(cmdArgs) != 2 {
			log.Fatal().Msg("use recover <version> <contract-sha256>")
		}
		v, err := strconv.ParseUint(cmdArgs[0], 10, 32)
		if err != nil {
			log.Fatal().Err(err).Msg("invalid version")
		}
		operation := db.RecoverMigration
		if cmd == "retry" {
			operation = db.RetryMigration
		}
		if err := operation(mgr.Pool, uint(v), cmdArgs[1]); err != nil {
			log.Fatal().Err(err).Msg("verified recovery failed")
		}

	case "up":
		options := flag.NewFlagSet("up", flag.ContinueOnError)
		lineage := options.String("admit-lineage", "", "explicit provenance of a pre-M1 installation")
		from := options.Uint("from-version", 0, "exact clean predecessor position")
		fingerprint := options.String("history-sha256", "", "selected frozen history identity from migrate plan")
		if err := options.Parse(cmdArgs); err != nil || options.NArg() != 0 {
			log.Fatal().Msg("invalid legacy admission options")
		}
		var admission *db.LegacyAdmission
		if *lineage != "" || *from != 0 || *fingerprint != "" {
			admission = &db.LegacyAdmission{Lineage: *lineage, Version: *from, HistorySHA256: *fingerprint}
		}
		// Queue independent up processes before WithInstance initializes the ledger.
		// Never borrow a runtime pool slot or relax the driver's lock timeout.
		// A dead writer releases this session lock. Admission still runs in full.
		ctx := context.Background()
		gate, err := pgx.ConnectConfig(ctx, mgr.Pool.Config().ConnConfig.Copy())
		if err != nil {
			log.Fatal().Err(err).Msg("migration coordinator unavailable")
		}
		defer gate.Close(ctx)
		if _, err = gate.Exec(ctx, "SELECT pg_advisory_lock(1129070936, 23101)"); err != nil {
			log.Fatal().Err(err).Msg("migration coordinator lock failed")
		}
		if err := db.MigrateWithLegacyAdmission(mgr.Pool, admission); err != nil {
			log.Fatal().Err(err).Msg("migrate up failed")
		}

	case "openid-federation-import":
		if len(cmdArgs) != 1 || (cmdArgs[0] != "--check" && cmdArgs[0] != "--activate") {
			log.Fatal().Msg("use openid-federation-import --check or --activate")
		}
		raw, err := json.Marshal(federation.LegacyAuthority(cfg.Federation))
		if err != nil {
			log.Fatal().Err(err).Msg("cannot encode bootstrap settings")
		}
		if _, err = federation.ParseAuthoritySettings(raw, true); err != nil {
			log.Fatal().Err(err).Msg("cannot import invalid bootstrap settings")
		}
		repo := repository.NewFederationRepository(mgr.Pool)
		ctx := context.Background()
		current, err := repo.ReadOpenIDAuthority(ctx, uuid.Nil)
		if err != nil {
			log.Fatal().Err(err).Msg("cannot read federation authority")
		}
		if current.PlatformRevision != 0 {
			fmt.Printf("PostgreSQL authority already active at platform revision %d\n", current.PlatformRevision)
			return
		}
		if cmdArgs[0] == "--activate" {
			saved, err := repo.UpdateOpenIDAuthority(ctx, uuid.Nil, current, raw, "installation:openid-federation-import")
			if err != nil {
				log.Fatal().Err(err).Msg("federation import failed")
			}
			fmt.Printf("PostgreSQL authority active at platform revision %d\n", saved.PlatformRevision)
		} else {
			fmt.Println("Bootstrap settings validated. No authority changes applied.")
		}

	case "down":
		steps := 1
		if len(cmdArgs) > 0 {
			n, err := strconv.Atoi(cmdArgs[0])
			if err != nil {
				log.Fatal().Msgf("invalid steps argument %q: must be an integer", cmdArgs[0])
			}
			steps = n
		}
		if err := db.MigrateDown(mgr.Pool, steps); err != nil {
			log.Fatal().Err(err).Msg("migrate down failed")
		}

	case "to":
		if len(cmdArgs) == 0 {
			log.Fatal().Msg("migrate to: missing version argument")
		}
		// Parse with a 32-bit size so the uint conversion cannot overflow.
		v, err := strconv.ParseUint(cmdArgs[0], 10, 32)
		if err != nil {
			log.Fatal().Msgf("invalid version %q: must be a non-negative 32-bit integer", cmdArgs[0])
		}
		if err := db.MigrateTo(mgr.Pool, uint(v)); err != nil {
			log.Fatal().Err(err).Msg("migrate to failed")
		}

	case "version":
		v, dirty, err := db.MigrateVersion(mgr.Pool)
		if err != nil {
			log.Fatal().Err(err).Msg("get version failed")
		}
		fmt.Printf("version: %d  dirty: %v\n", v, dirty)

	case "force":
		if len(cmdArgs) == 0 {
			log.Fatal().Msg("migrate force: missing version argument")
		}
		// Parse with a 31-bit size so the value fits a non-negative int on all
		// platforms and the conversion cannot overflow.
		v, err := strconv.ParseUint(cmdArgs[0], 10, 31)
		if err != nil {
			log.Fatal().Msgf("invalid version %q: must be a non-negative 31-bit integer", cmdArgs[0])
		}
		if err := db.MigrateForce(mgr.Pool, int(v)); err != nil {
			log.Fatal().Err(err).Msg("migrate force failed")
		}
		fmt.Printf("forced version to %d\n", v)

	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: migrate [-config <path>] <command> [args]

Commands (use plan to inspect provenance; legacy up requires explicit admission):
  plan            Print selected lineage, frozen history identity and future contracts (no DB)
  up [--admit-lineage public|private --from-version N --history-sha256 HASH]
                  Apply migrations; legacy admission never clears dirty or converts distributions
  openid-federation-import --check|--activate  Validate or activate mounted federation settings
  down [N]        Roll back N steps (default 1; use -1 for all)
  to <version>    Migrate to the specified version
  version         Print current schema version
  recover <v> <hash> Acknowledge a committed future transaction with a verified receipt
  retry <v> <hash>   Reset an uncommitted future transaction after verified preconditions
  force <version>   Refused: unverified bookkeeping changes are unsupported`)
}
