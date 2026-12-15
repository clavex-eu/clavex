package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4/database"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

type schemaReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type lineageDriver struct {
	database.Driver
	db             *sql.DB
	plan           *migrationPlan
	recoverVersion uint
	recoverHash    string
	retry          bool
	legacy         *LegacyAdmission
}

func (d *lineageDriver) Lock() error {
	if err := d.Driver.Lock(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := d.admit(ctx); err != nil {
		return errors.Join(err, d.Driver.Unlock())
	}
	return nil
}
func (d *lineageDriver) Unlock() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Only attest a clean completed baseline. A failed payload stays dirty.
	v, dirty, err := d.Version()
	if err == nil && !dirty && v >= int(d.plan.Baseline) {
		err = verifySchemaProfile(ctx, d.db, d.plan, uint(v))
		if err == nil {
			_, err = d.db.ExecContext(ctx, `UPDATE public.clavex_schema_lineage SET admitted_version=$1 WHERE singleton AND admitted_version IS NULL`, d.plan.Baseline)
		}
	}
	return errors.Join(err, d.Driver.Unlock())
}

func (p *migrationPlan) historyHash() string { data, _ := json.Marshal(p.History); return sha(data) }

func (d *lineageDriver) admit(ctx context.Context) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	v, dirty, err := readMigrationPosition(ctx, tx, "public")
	if err != nil {
		return err
	}
	hv, hd, err := readMigrationPosition(ctx, tx, "identity")
	if err != nil {
		return err
	}
	if hd {
		return fmt.Errorf("dirty historical identity ledger: operator recovery required")
	}
	if dirty && d.recoverHash == "" {
		return fmt.Errorf("dirty public ledger at %d: verified recovery required", v)
	}
	if !dirty && hv > v {
		if err := verifySchemaProfile(ctx, tx, d.plan, uint(hv)); err != nil {
			return fmt.Errorf("split-ledger admission: %w", err)
		}
		// Clean, proven legacy-only advance under the engine's lock. Never clear dirty.
		if hv > int(d.plan.Baseline) {
			return fmt.Errorf("unsupported historical ledger")
		}
		if v < 0 {
			_, err = tx.ExecContext(ctx, `INSERT INTO public.schema_migrations(version,dirty) VALUES ($1,false)`, hv)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE public.schema_migrations SET version=$1 WHERE NOT dirty`, hv)
		}
		if err != nil {
			return err
		}
		v = hv
	}
	if v > int(d.plan.head()) || v < -1 {
		return fmt.Errorf("unsupported schema position %d", v)
	}
	if v >= 0 {
		if err := verifySchemaProfile(ctx, tx, d.plan, uint(v)); err != nil {
			return err
		}
	} else {
		var empty bool
		err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('identity','sessions','audit','public') AND c.relkind IN ('r','p','v','m','S') AND NOT (n.nspname='public' AND c.relname IN ('schema_migrations','clavex_schema_lineage','clavex_schema_changes','clavex_schema_recoveries')) AND NOT EXISTS(SELECT 1 FROM pg_depend d WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e'))`).Scan(&empty)
		if err != nil {
			return err
		}
		if !empty {
			return fmt.Errorf("unversioned nonempty identity database: explicit provenance required")
		}
	}
	var metadataCount int
	if err = tx.QueryRowContext(ctx, `SELECT (to_regclass('public.clavex_schema_lineage') IS NOT NULL)::int+(to_regclass('public.clavex_schema_changes') IS NOT NULL)::int+(to_regclass('public.clavex_schema_recoveries') IS NOT NULL)::int`).Scan(&metadataCount); err != nil {
		return err
	}
	if metadataCount != 0 && metadataCount != 3 {
		return fmt.Errorf("partial/unknown migration metadata: operator diagnosis required")
	}
	if metadataCount == 0 && v >= 0 {
		if dirty || v > int(d.plan.Baseline) {
			return fmt.Errorf("unadmitted nonlegacy/dirty schema")
		}
		if d.legacy == nil || d.legacy.Lineage != d.plan.Lineage || int(d.legacy.Version) != v || d.legacy.HistorySHA256 != d.plan.historyHash() {
			return fmt.Errorf("explicit legacy admission required: lineage=%s from=%d history_sha256=%s", d.plan.Lineage, v, d.plan.historyHash())
		}
	}
	if metadataCount == 3 {
		var rows int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM public.clavex_schema_lineage`).Scan(&rows); err != nil {
			return err
		}
		if rows != 1 {
			return fmt.Errorf("invalid lineage metadata cardinality")
		}
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS public.clavex_schema_lineage (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), format smallint NOT NULL DEFAULT 1 CHECK(format=1), lineage text NOT NULL,
 history_sha256 text NOT NULL, origin_version bigint NOT NULL, admitted_version bigint, actor text NOT NULL DEFAULT current_user, created_at timestamptz NOT NULL DEFAULT clock_timestamp());
 CREATE TABLE IF NOT EXISTS public.clavex_schema_changes (
 logical_id text PRIMARY KEY, version bigint NOT NULL UNIQUE,
 payload_sha256 text NOT NULL, contract_sha256 text NOT NULL, body_sha256 text NOT NULL,
 plan_sha256 text NOT NULL, completed_at timestamptz NOT NULL DEFAULT clock_timestamp());
 CREATE TABLE IF NOT EXISTS public.clavex_schema_recoveries (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 action text NOT NULL CHECK(action IN ('acknowledge','retry')),
 failed_version bigint NOT NULL, resulting_version bigint NOT NULL,
 contract_sha256 text NOT NULL, actor text NOT NULL DEFAULT current_user,
 executed_at timestamptz NOT NULL DEFAULT clock_timestamp());
 REVOKE ALL ON public.clavex_schema_lineage,public.clavex_schema_changes,public.clavex_schema_recoveries FROM PUBLIC;
 GRANT SELECT ON public.clavex_schema_lineage,public.clavex_schema_changes,public.clavex_schema_recoveries TO clavex;`); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO public.clavex_schema_lineage(singleton,lineage,history_sha256,origin_version) VALUES(true,$1,$2,$3) ON CONFLICT(singleton) DO NOTHING`, d.plan.Lineage, d.plan.historyHash(), v); err != nil {
		return err
	}
	var lineage, history string
	var format int
	var admitted sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT lineage,history_sha256,admitted_version,format FROM public.clavex_schema_lineage WHERE singleton`).Scan(&lineage, &history, &admitted, &format); err != nil {
		return err
	}
	if admitted.Valid && v < int(admitted.Int64) {
		return fmt.Errorf("execution position precedes admitted lineage boundary")
	}
	if format != 1 || lineage != d.plan.Lineage || history != d.plan.historyHash() || (admitted.Valid && admitted.Int64 != int64(d.plan.Baseline)) {
		return fmt.Errorf("migration lineage/history mismatch; distribution conversion forbidden")
	}
	if err = verifyReceipts(ctx, tx, d.plan, v, dirty); err != nil {
		return err
	}
	if d.recoverHash != "" {
		if !matchesDirtyPosition(v, dirty, d.recoverVersion) {
			return fmt.Errorf("recovery requires the exact dirty position")
		}
		c := d.plan.change(d.recoverVersion)
		if c == nil || c.contractHash() != d.recoverHash {
			return fmt.Errorf("recovery contract mismatch")
		}
		var recorded string
		err = tx.QueryRowContext(ctx, `SELECT contract_sha256 FROM public.clavex_schema_changes WHERE version=$1`, v).Scan(&recorded)
		if d.retry {
			if err == nil {
				return fmt.Errorf("committed transaction cannot be reset for retry")
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			// Every admitted future payload and its receipt share a transaction.
			// No receipt, after reacquiring the migration lock, means no commit.
			for _, q := range c.Preconditions {
				var ok bool
				if err = tx.QueryRowContext(ctx, q).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("retry precondition failed")
				}
			}
			previous := d.plan.Baseline
			for _, change := range d.plan.Changes {
				if change.Version >= d.recoverVersion {
					break
				}
				previous = change.Version
			}
			if _, err = tx.ExecContext(ctx, `UPDATE public.schema_migrations SET version=$1,dirty=false WHERE version=$2 AND dirty`, previous, v); err != nil {
				return err
			}
		} else {
			if err != nil {
				return fmt.Errorf("committed receipt required: %w", err)
			}
			if recorded != d.recoverHash {
				return fmt.Errorf("receipt mismatch")
			}
			for _, q := range c.Postconditions {
				var ok bool
				if err = tx.QueryRowContext(ctx, q).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("recovery postcondition failed")
				}
			}
			if _, err = tx.ExecContext(ctx, `UPDATE public.schema_migrations SET dirty=false WHERE version=$1 AND dirty`, v); err != nil {
				return err
			}
		}
		action := "acknowledge"
		if d.retry {
			action = "retry"
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.clavex_schema_recoveries(action,failed_version,resulting_version,contract_sha256) SELECT $1,$2,version,$3 FROM public.schema_migrations`, action, v, d.recoverHash); err != nil {
			return err
		}

	}
	return tx.Commit()
}

func readMigrationPosition(ctx context.Context, r schemaReader, schema string) (int, bool, error) {
	// schema is selected only by callers below, never external input.
	if schema != "public" && schema != "identity" {
		return 0, false, fmt.Errorf("invalid ledger schema")
	}
	var exists bool
	if err := r.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, schema+".schema_migrations").Scan(&exists); err != nil {
		return 0, false, err
	}
	if !exists {
		return -1, false, nil
	}
	rows, err := r.QueryContext(ctx, `SELECT version,dirty FROM `+schema+`.schema_migrations`)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	v := -1
	var dirty bool
	count := 0
	for rows.Next() {
		if err = rows.Scan(&v, &dirty); err != nil {
			return 0, false, err
		}
		count++
	}
	if err = rows.Err(); err != nil {
		return 0, false, err
	}
	if count > 1 {
		return 0, false, fmt.Errorf("multiple migration positions")
	}
	return v, dirty, nil
}

func verifySchemaProfile(ctx context.Context, r schemaReader, p *migrationPlan, v uint) error {
	if v > p.head() {
		return fmt.Errorf("schema newer than binary")
	}
	if v > p.Baseline && p.change(v) == nil {
		return fmt.Errorf("unknown planned schema position %d", v)
	}
	if v <= p.Baseline {
		namePrefix := fmt.Sprintf("%06d_", v)
		found := false
		for name := range p.History {
			if strings.HasPrefix(name, namePrefix) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("unknown historical position %d", v)
		}
	}
	var billing bool
	if err := r.QueryRowContext(ctx, `SELECT to_regclass('identity.org_billing') IS NOT NULL OR to_regclass('public.org_billing') IS NOT NULL`).Scan(&billing); err != nil {
		return err
	}
	if (p.Lineage == "public" && billing) || (p.Lineage == "private" && v >= 170 && !billing) {
		return fmt.Errorf("reserved schema/lineage mismatch")
	}
	if v >= 17 {
		var ok bool
		if err := r.QueryRowContext(ctx, `SELECT to_regclass('identity.organizations') IS NOT NULL AND to_regclass('identity.users') IS NOT NULL AND to_regclass('sessions.refresh_tokens') IS NOT NULL AND to_regclass('audit.audit_logs') IS NOT NULL`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("incomplete core schema")
		}
	}
	if v >= 199 {
		var body string
		if err := r.QueryRowContext(ctx, `SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('identity.record_cross_org_trust_insert()')`).Scan(&body); err != nil {
			return fmt.Errorf("trust-history profile: %w", err)
		}
		if sha([]byte(body)) != p.auditBodySHA {
			return fmt.Errorf("audit-actor baseline profile mismatch")
		}
	}
	if p.Lineage == "public" && v >= 202 {
		var ok bool
		if err := r.QueryRowContext(ctx, `SELECT bool_and(has_table_privilege('clavex',object_name,privilege)) FROM (VALUES ('identity.cross_org_trusts','SELECT'),('identity.cross_org_trusts','INSERT'),('identity.cross_org_trusts','UPDATE'),('identity.cross_org_trust_versions','SELECT'),('identity.cross_org_trust_versions','INSERT')) AS required(object_name,privilege)`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("directional-trust privileges missing")
		}
	}
	if v >= 217 {
		var ok bool
		if err := r.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity' AND table_name='signing_keys' AND column_name='pqc_key_format') AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='identity.signing_keys'::regclass AND tgname='signing_keys_pqc_format' AND NOT tgisinternal AND tgenabled='O')`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("PQC custody baseline missing")
		}
		var body string
		if err := r.QueryRowContext(ctx, `SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('identity.guard_pqc_key_format()')`).Scan(&body); err != nil {
			return err
		}
		if sha([]byte(body)) != p.pqcBodySHA {
			return fmt.Errorf("PQC custody function differs from frozen baseline")
		}
	}
	return nil
}

func verifyReceipts(ctx context.Context, r schemaReader, p *migrationPlan, version int, dirty bool) error {
	rows, err := r.QueryContext(ctx, `SELECT logical_id,version,payload_sha256,contract_sha256,body_sha256,plan_sha256 FROM public.clavex_schema_changes ORDER BY version`)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[uint]bool{}
	for rows.Next() {
		var id, payload, contract, bodyHash, plan string
		var v uint
		if err = rows.Scan(&id, &v, &payload, &contract, &bodyHash, &plan); err != nil {
			return err
		}
		c := p.change(v)
		if c == nil {
			return fmt.Errorf("unknown applied change")
		}
		body, e := c.transactionBody()
		if e != nil {
			return e
		}
		if id != c.ID || payload != c.SHA256 || contract != c.contractHash() || bodyHash != sha([]byte(body)) || plan != p.prefixHash(v) || int(v) > version {
			return fmt.Errorf("applied change receipt mismatch")
		}
		if seen[v] {
			return fmt.Errorf("duplicate applied change receipt")
		}
		seen[v] = true
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, c := range p.Changes {
		if int(c.Version) <= version && (!dirty || int(c.Version) != version) && !seen[c.Version] {
			return fmt.Errorf("missing applied change receipt")
		}
	}
	return nil
}

// CheckSchemaAdmission is read-only and mandatory when startup migration writes
// are disabled. It never creates metadata or repairs a ledger using runtime rights.
func CheckSchemaAdmission(pool *pgxpool.Pool) error {
	history, data, err := migrationHistory()
	if err != nil {
		return err
	}
	p, err := loadMigrationPlan(history, data)
	if err != nil {
		return err
	}
	// ConnString retains the original parsed DSN and can differ from a pool's
	// effective database/user after configuration changes. Inspect the exact
	// connection identity used by the runtime, never the original DSN instead.
	conn := stdlib.OpenDB(*pool.Config().ConnConfig.Copy())
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	v, dirty, err := readMigrationPosition(ctx, tx, "public")
	if err != nil {
		return err
	}
	if dirty || v != int(p.head()) {
		return fmt.Errorf("runtime schema not at a supported clean position")
	}
	hv, hd, err := readMigrationPosition(ctx, tx, "identity")
	if err != nil {
		return err
	}
	if hd || hv > v {
		return fmt.Errorf("unreconciled historical ledger")
	}
	var metadataTables int
	if err = tx.QueryRowContext(ctx, `SELECT (to_regclass('public.clavex_schema_lineage') IS NOT NULL)::int+(to_regclass('public.clavex_schema_changes') IS NOT NULL)::int+(to_regclass('public.clavex_schema_recoveries') IS NOT NULL)::int`).Scan(&metadataTables); err != nil {
		return err
	}
	if metadataTables != 3 {
		return fmt.Errorf("incomplete runtime migration metadata")
	}
	var metadataRows int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM public.clavex_schema_lineage`).Scan(&metadataRows); err != nil {
		return err
	}
	if metadataRows != 1 {
		return fmt.Errorf("invalid runtime lineage metadata cardinality")
	}
	var lineage, hash string
	var format int
	var admitted sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT lineage,history_sha256,admitted_version,format FROM public.clavex_schema_lineage WHERE singleton`).Scan(&lineage, &hash, &admitted, &format); err != nil {
		return fmt.Errorf("migration admission required: %w", err)
	}
	if format != 1 || lineage != p.Lineage || hash != p.historyHash() || !admitted.Valid || admitted.Int64 != int64(p.Baseline) {
		return fmt.Errorf("runtime lineage mismatch")
	}
	if err = verifySchemaProfile(ctx, tx, p, uint(v)); err != nil {
		return err
	}
	if err = verifyReceipts(ctx, tx, p, v, false); err != nil {
		return err
	}
	return tx.Commit()
}

// A failed explicit future transaction must be rolled back on the very same
// driver session before releasing its session-level lock. Do not mask SQL errors.
func (d *lineageDriver) Run(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	current, dirty, err := d.Version()
	if err != nil {
		return err
	}
	if current > int(d.plan.Baseline) {
		c := d.plan.change(uint(current))
		if !dirty || c == nil {
			return fmt.Errorf("future execution requires a dirty planned position")
		}
		expected, err := c.wrapped(d.plan)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, expected) {
			return fmt.Errorf("future execution payload differs from the immutable plan")
		}
	}
	if err = d.Driver.Run(bytes.NewReader(data)); err != nil {
		return errors.Join(err, d.Driver.Run(strings.NewReader("ROLLBACK;")))
	}
	return nil
}

// SetVersion retains golang-migrate bookkeeping while enforcing the admitted
// boundary before any historical down SQL or unreceipted future clean position.
func (d *lineageDriver) SetVersion(version int, dirty bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var admitted sql.NullInt64
	if err := d.db.QueryRowContext(ctx, `SELECT admitted_version FROM public.clavex_schema_lineage WHERE singleton`).Scan(&admitted); err != nil {
		return err
	}
	if admitted.Valid && admitted.Int64 != int64(d.plan.Baseline) {
		return fmt.Errorf("unknown admitted boundary")
	}
	if admitted.Valid && version < int(d.plan.Baseline) {
		return fmt.Errorf("admitted lineage boundary cannot be rolled back; restore the supported snapshot")
	}
	if version > int(d.plan.head()) {
		return fmt.Errorf("position exceeds migration plan")
	}
	if version > int(d.plan.Baseline) {
		if d.plan.change(uint(version)) == nil {
			return fmt.Errorf("unknown future position")
		}
		if !admitted.Valid {
			current, currentDirty, err := d.Version()
			if err != nil {
				return err
			}
			if currentDirty || current < int(d.plan.Baseline) {
				return fmt.Errorf("future migration requires a clean verified baseline")
			}
			if err = verifySchemaProfile(ctx, d.db, d.plan, uint(current)); err != nil {
				return err
			}
			if _, err = d.db.ExecContext(ctx, `UPDATE public.clavex_schema_lineage SET admitted_version=$1 WHERE singleton AND admitted_version IS NULL`, d.plan.Baseline); err != nil {
				return err
			}
		}
		if !dirty {
			if err := verifyReceipts(ctx, d.db, d.plan, version, false); err != nil {
				return err
			}
		}
	}
	return d.Driver.SetVersion(version, dirty)
}

// Compare only nonnegative database positions, without narrowing the operator's version.
func matchesDirtyPosition(position int, dirty bool, requested uint) bool {
	return dirty && position >= 0 && uint(position) == requested
}
