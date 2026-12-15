package db

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/merkle"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestAuditIntegrityV2Sealing(t *testing.T) {
	ctx := t.Context()
	pool := lineageTestPool(t)
	require.NoError(t, MigrateTo(pool, 221))
	org := projectionTestOrg(t, ctx, pool)
	other := projectionTestOrg(t, ctx, pool)
	created := time.Now().UTC().Truncate(time.Microsecond).Add(-100 * 24 * time.Hour)
	insert := func(tx interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, tenant uuid.UUID, eid string) int64 {
		var id int64
		require.NoError(t, tx.QueryRow(ctx, `INSERT INTO audit.audit_logs (org_id,event_id,action,status,resource_type,created_at)
			VALUES ($1,$2,'test.action','success','record',$3) RETURNING id`, tenant, eid, created).Scan(&id))
		return id
	}
	cutover := insert(pool, org, "cutover")
	_ = insert(pool, other, "legacy")
	repo := repository.NewAuditRepository(pool)
	keyA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	legacy := merkle.NewSealer(repo, merkle.SealOptions{Key: keyA, KID: "legacy", BatchSize: 1})
	n, err := legacy.SealOrg(ctx, org)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoError(t, Migrate(pool))
	originalV1, err := repo.LatestCheckpoint(ctx, org)
	require.NoError(t, err)
	require.NoError(t, merkle.Verify(&merkle.Proof{
		MerkleRoot: originalV1.MerkleRoot, PrevRoot: originalV1.PrevRoot, ChainHash: originalV1.ChainHash, Signature: originalV1.Signature,
	}, &keyA.PublicKey))
	var lineage uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, "SELECT audit.integrity_activate($1)", org).Scan(&lineage))

	deleted, err := repo.DeleteExpiredEvents(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, deleted, "legacy retention keeps its existing path")
	_, err = pool.Exec(ctx, "DELETE FROM audit.audit_logs WHERE id=$1", cutover)
	require.ErrorContains(t, err, "guarded purge")
	_, err = pool.Exec(ctx, "UPDATE audit.audit_logs SET action='changed' WHERE id=$1", cutover)
	require.ErrorContains(t, err, "protected fields cannot change")

	keyB, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sealerA := merkle.NewSealer(repo, merkle.SealOptions{Key: keyA, KID: "previous"})
	sealerB := merkle.NewSealer(repo, merkle.SealOptions{Key: keyB, KID: "current"})
	failing := merkle.NewSealer(repo, merkle.SealOptions{
		ResolveKey: func(context.Context, uuid.UUID) (*rsa.PrivateKey, string, error) {
			return nil, "", errors.New("fixture signer unavailable")
		},
	})
	sealed, err := failing.SealIntegrityV2(ctx, pool, org)
	require.ErrorContains(t, err, "signer unavailable")
	require.False(t, sealed)

	late, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer late.Rollback(ctx)
	lateID := insert(late, org, "late")
	committedFirst := insert(pool, org, "committed-first")
	require.Greater(t, committedFirst, lateID)

	// A stale process cannot publish without the live tenant authority lock.
	owner, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer owner.Rollback(ctx)
	var ownerLineage uuid.UUID
	require.NoError(t, owner.QueryRow(ctx, "SELECT lineage FROM audit.integrity_chains WHERE org_id=$1 FOR NO KEY UPDATE", org).Scan(&ownerLineage))
	sealed, err = sealerA.SealIntegrityV2(ctx, pool, org)
	require.NoError(t, err)
	require.False(t, sealed)
	require.NoError(t, owner.Rollback(ctx))

	type result struct {
		sealed bool
		err    error
	}
	start, results := make(chan struct{}), make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			ok, err := sealerA.SealIntegrityV2(ctx, pool, org)
			results <- result{ok, err}
		}()
	}
	close(start)
	a, b := <-results, <-results
	require.NoError(t, a.err)
	require.NoError(t, b.err)
	require.NotEqual(t, a.sealed, b.sealed)
	require.NoError(t, late.Commit(ctx))
	sealed, err = sealerB.SealIntegrityV2(ctx, pool, org)
	require.NoError(t, err)
	require.True(t, sealed)

	checkpoints := make([]merkle.AuditV2Checkpoint, 2)
	receipts := make([]string, 2)
	keys := make(map[string]string)
	for i := range checkpoints {
		cp := &checkpoints[i]
		var hash string
		require.NoError(t, pool.QueryRow(ctx, `SELECT envelope,signature,public_key,encode(checkpoint_hash,'hex')
			FROM audit.integrity_checkpoints WHERE org_id=$1 AND sequence=$2`, org, i+1).
			Scan(&cp.Envelope, &cp.Signature, &cp.PublicKey, &hash))
		receipts[i] = hash
		digest := sha256.Sum256(cp.PublicKey)
		keys[[]string{"previous", "current"}[i]] = hex.EncodeToString(digest[:])
	}
	trusted := func(tenant uuid.UUID, kid, digest string) bool { return tenant == org && keys[kid] == digest }
	require.NoError(t, merkle.VerifyAuditV2Chain(org, lineage, checkpoints, 2, receipts[1], trusted))
	require.Error(t, merkle.VerifyAuditV2Chain(org, lineage, checkpoints[:1], 2, receipts[1], trusted))
	require.Error(t, merkle.VerifyAuditV2Chain(other, lineage, checkpoints, 0, "", trusted))
	require.Error(t, merkle.VerifyAuditV2Chain(org, lineage, checkpoints[1:], 0, "", trusted))
	var envelope merkle.AuditV2Envelope
	require.NoError(t, json.Unmarshal(checkpoints[0].Envelope, &envelope))
	require.Equal(t, "pre-v2-completeness-unknown", envelope.History)
	require.Equal(t, 1, envelope.CutoverCount)
	require.True(t, envelope.DrainedSnapshot)

	var members []merkle.AuditV2Member
	rows, err := pool.Query(ctx, `SELECT event_id,digest,captured_at_cutover FROM audit.integrity_members
		WHERE org_id=$1 AND checkpoint_sequence=1 ORDER BY position`, org)
	require.NoError(t, err)
	for rows.Next() {
		var member merkle.AuditV2Member
		require.NoError(t, rows.Scan(&member.ID, &member.Digest, &member.Cutover))
		members = append(members, member)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []int64{cutover, committedFirst}, []int64{members[0].ID, members[1].ID})
	typeName := "record"
	event := merkle.AuditV2Event{
		Org: org, ID: cutover, CreatedAt: created, EventID: "cutover", Action: "test.action", Status: "success",
		ResourceType: &typeName,
	}
	require.NoError(t, merkle.VerifyAuditV2Membership(checkpoints[0], members, cutover, &event, trusted))
	require.NoError(t, merkle.VerifyAuditV2Membership(checkpoints[0], members, cutover, nil, trusted))
	require.Error(t, merkle.VerifyAuditV2Membership(checkpoints[0], members[:1], cutover, nil, trusted))
	require.Error(t, merkle.VerifyAuditV2Membership(checkpoints[0], members, lateID, nil, trusted))
	event.Action = "modified"
	require.Error(t, merkle.VerifyAuditV2Membership(checkpoints[0], members, cutover, &event, trusted))

	// A failed member update rolls back the new signed checkpoint as well.
	_ = insert(pool, org, "rollback")
	_, err = pool.Exec(ctx, `CREATE FUNCTION audit.test_reject_integrity_update() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture interrupted finish'; END $$;
		CREATE TRIGGER test_reject_integrity_update BEFORE UPDATE ON audit.integrity_members
		FOR EACH ROW EXECUTE FUNCTION audit.test_reject_integrity_update()`)
	require.NoError(t, err)
	sealed, err = sealerB.SealIntegrityV2(ctx, pool, org)
	require.ErrorContains(t, err, "fixture interrupted finish")
	require.False(t, sealed)
	require.NoError(t, pool.QueryRow(ctx, "SELECT COUNT(*) FROM audit.integrity_checkpoints WHERE org_id=$1", org).Scan(&n))
	require.Equal(t, 2, n)
	_, err = pool.Exec(ctx, "DROP TRIGGER test_reject_integrity_update ON audit.integrity_members")
	require.NoError(t, err)
	sealed, err = sealerB.SealIntegrityV2(ctx, pool, org)
	require.NoError(t, err)
	require.True(t, sealed)

	// Existing org anonymization clears the FK, while the captured membership
	// and commitment remain independently verifiable.
	_, err = pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1", org)
	require.NoError(t, err)
	var anonymized bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT org_id IS NULL FROM audit.audit_logs WHERE id=$1", cutover).Scan(&anonymized))
	require.True(t, anonymized)
	require.NoError(t, merkle.VerifyAuditV2Chain(org, lineage, checkpoints, 2, receipts[1], trusted))
}

func TestAuditIntegrityV2GuardedPurge(t *testing.T) {
	ctx := t.Context()
	role := pgx.Identifier{"audit_sealer_" + uuid.NewString()}.Sanitize()
	var extra string
	var admin *pgxpool.Pool
	t.Cleanup(func() {
		if admin != nil {
			defer admin.Close()
			_, err := admin.Exec(context.Background(), "DROP ROLE "+role+extra)
			require.NoError(t, err)
		}
	})
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	org := projectionTestOrg(t, ctx, pool)
	other := projectionTestOrg(t, ctx, pool)
	var lineage uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, "SELECT audit.integrity_activate($1)", org).Scan(&lineage))
	age := time.Now().UTC().Truncate(time.Microsecond).Add(-100 * 24 * time.Hour)
	insert := func(tenant uuid.UUID, eid string, created time.Time) int64 {
		var id int64
		require.NoError(t, pool.QueryRow(ctx, `INSERT INTO audit.audit_logs (org_id,event_id,action,status,created_at)
			VALUES ($1,$2,'test.action','success',$3) RETURNING id`, tenant, eid, created).Scan(&id))
		return id
	}
	removeID := insert(org, "old", age)
	keepID := insert(org, "fresh", time.Now())
	legacyID := insert(other, "other", age)
	repo := repository.NewAuditRepository(pool)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "CREATE ROLE "+role+" NOSUPERUSER NOCREATEDB NOCREATEROLE")
	require.NoError(t, err)
	admin, err = pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, fmt.Sprintf(`
		GRANT USAGE ON SCHEMA audit TO %[1]s;
		GRANT SELECT ON audit.audit_logs TO %[1]s;
        GRANT USAGE ON SCHEMA identity TO %[1]s;
        GRANT SELECT ON identity.organizations,identity.audit_retention TO %[1]s;
        GRANT EXECUTE ON FUNCTION identity.purge_retired_issuance() TO %[1]s;
		GRANT SELECT, INSERT ON audit.integrity_checkpoints TO %[1]s;
		GRANT SELECT, UPDATE (checkpoint_sequence, position) ON audit.integrity_members TO %[1]s;
		GRANT EXECUTE ON FUNCTION audit.integrity_claim(uuid) TO %[1]s;`, role))
	require.NoError(t, err)
	runConfig := pool.Config()
	runConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	runtime, err := pgxpool.NewWithConfig(ctx, runConfig)
	require.NoError(t, err)
	defer runtime.Close()
	// The restricted hourly sweep must distinguish a legacy backlog from
	// V2 events awaiting the independent pinned purge.
	restricted := repository.NewAuditRepository(runtime)
	_, err = restricted.DeleteExpiredEvents(ctx)
	require.ErrorContains(t, err, "expired legacy audit events")
	require.NoError(t, repo.UpsertRetention(ctx, &repository.AuditRetention{OrgID: other, RetentionDays: 120}))
	deleted, err := restricted.DeleteExpiredEvents(ctx)
	require.NoError(t, err)
	require.Zero(t, deleted)
	sealer := merkle.NewSealer(repo, merkle.SealOptions{Key: key, KID: "test-key"})
	sealed, err := sealer.SealIntegrityV2(ctx, runtime, org)
	require.NoError(t, err)
	require.True(t, sealed)

	type pin struct {
		head  []byte
		fence uuid.UUID
	}
	getPin := func() pin {
		var p pin
		require.NoError(t, pool.QueryRow(ctx, `SELECT c.checkpoint_hash, f.fence FROM audit.integrity_checkpoints c
			JOIN audit_integrity_control.retention_fences f ON f.org_id=c.org_id
			WHERE c.org_id=$1 ORDER BY c.sequence DESC LIMIT 1`, org).Scan(&p.head, &p.fence))
		return p
	}
	purge := func(db *pgxpool.Pool, tenant uuid.UUID, pinned pin) (int, error) {
		var count int
		err := db.QueryRow(ctx, "SELECT audit.integrity_purge($1,$2,$3,$4,20)", tenant, lineage, pinned.head, pinned.fence).Scan(&count)
		return count, err
	}

	original := getPin()
	_, err = purge(runtime, org, original)
	require.ErrorContains(t, err, "permission denied")
	_, err = runtime.Exec(ctx, "SELECT audit.integrity_hold_place($1,'unauthorized')", org)
	require.ErrorContains(t, err, "permission denied")
	_, err = runtime.Exec(ctx, "DELETE FROM audit.audit_logs WHERE id=$1", removeID)
	require.ErrorContains(t, err, "permission denied")
	_, err = pool.Exec(ctx, "DELETE FROM audit.audit_logs WHERE id=$1", removeID)
	require.ErrorContains(t, err, "guarded purge")
	runtime.Reset()
	restored := cloneAuditFixture(t, pool)

	_ = insert(org, "new-checkpoint", time.Now())
	sealed, err = sealer.SealIntegrityV2(ctx, runtime, org)
	require.NoError(t, err)
	require.True(t, sealed)
	newHead := getPin()
	require.NotEqual(t, original.head, newHead.head)
	_, err = purge(restored, org, newHead)
	require.ErrorContains(t, err, "recovery pin differs", "an older checkpoint cannot satisfy the newer head")
	original = newHead

	owner := "executor_" + uuid.NewString()
	login := "operator_" + uuid.NewString()
	ownerSQL := pgx.Identifier{owner}.Sanitize()
	loginSQL := pgx.Identifier{login}.Sanitize()
	extra = "," + ownerSQL + "," + loginSQL
	_, err = pool.Exec(ctx, "CREATE ROLE "+ownerSQL+" NOLOGIN; CREATE ROLE "+loginSQL+" LOGIN")
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "SELECT audit.install_retention_executor($1::text::regrole)", ownerSQL)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "GRANT USAGE ON SCHEMA audit TO "+loginSQL+"; GRANT EXECUTE ON FUNCTION audit.maintain_retention(uuid) TO "+loginSQL)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO audit_integrity_control.operators VALUES($1::text::regrole,$2)", loginSQL, org)
	require.NoError(t, err)
	config := pool.Config()
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET SESSION AUTHORIZATION "+loginSQL)
		return err
	}
	maint, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	defer maint.Close()
	const call = "SELECT audit.maintain_retention($1)"
	maintain := func() (int, error) { var n int; err := maint.QueryRow(ctx, call, org).Scan(&n); return n, err }
	for _, client := range []*pgxpool.Pool{maint, runtime} {
		var unsafe bool
		require.NoError(t, client.QueryRow(ctx, "SELECT has_table_privilege('audit.audit_logs','DELETE,TRUNCATE') OR pg_has_role(current_user,$1,'MEMBER')", owner).Scan(&unsafe))
		require.False(t, unsafe)
	}
	_, err = runtime.Exec(ctx, call, org)
	require.ErrorContains(t, err, "permission denied")
	_, err = maint.Exec(ctx, call, other)
	require.ErrorContains(t, err, "unauthorized")
	_, err = maintain()
	require.ErrorContains(t, err, "no rows")
	var trustedDER []byte
	require.NoError(t, pool.QueryRow(ctx, "SELECT public_key FROM audit.integrity_checkpoints WHERE org_id=$1 AND sequence=1", org).Scan(&trustedDER))
	fingerprint := sha256.Sum256(trustedDER)
	trust := func(tenant uuid.UUID, kid, hash string) bool {
		return tenant == org && kid == "test-key" && hash == hex.EncodeToString(fingerprint[:])
	}
	verify := func(p pin) error {
		return merkle.RecordVerifiedRetention(ctx, pool, org, lineage, p.fence, p.head, trust)
	}
	require.NoError(t, verify(original))
	holdTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer holdTx.Rollback(ctx)
	var hold uuid.UUID
	require.NoError(t, holdTx.QueryRow(ctx, "SELECT audit.integrity_hold_place($1,'synthetic-case')", org).Scan(&hold))
	purgeErr := make(chan error, 1)
	go func() { _, err := maintain(); purgeErr <- err }()
	require.Eventually(t, func() bool {
		var waiting bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE
			datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT audit.maintain_retention%')`).Scan(&waiting)
		return err == nil && waiting
	}, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, holdTx.Commit(ctx))
	require.ErrorContains(t, <-purgeErr, "recovery pin differs")

	require.NoError(t, verify(getPin()))
	_, err = maintain()
	require.ErrorContains(t, err, "legal hold blocks purge")
	_, err = pool.Exec(ctx, "SELECT audit.integrity_hold_release($1,$2)", other, hold)
	require.ErrorContains(t, err, "hold is absent")
	_, err = pool.Exec(ctx, "SELECT audit.integrity_hold_release($1,$2)", org, hold)
	require.NoError(t, err)

	require.NoError(t, repo.UpsertRetention(ctx, &repository.AuditRetention{OrgID: org, RetentionDays: 120}))
	pin120 := getPin()
	count, err := purge(pool, org, pin120)
	require.NoError(t, err)
	require.Zero(t, count, "retention policy must protect a 100-day-old event")
	require.NoError(t, repo.UpsertRetention(ctx, &repository.AuditRetention{OrgID: org, RetentionDays: 90}))
	_, err = purge(pool, org, pin120)
	require.ErrorContains(t, err, "recovery pin differs")

	_, err = pool.Exec(ctx, "SELECT audit.integrity_set_evidence_days($1,120)", org)
	require.NoError(t, err)
	count, err = purge(pool, org, getPin())
	require.NoError(t, err)
	require.Zero(t, count, "the explicit retained-event evidence horizon protects the full record")
	_, err = pool.Exec(ctx, "SELECT audit.integrity_set_evidence_days($1,0)", org)
	require.NoError(t, err)

	_ = insert(org, "unsealed", age)
	_, err = runtime.Exec(ctx, "UPDATE audit.integrity_members SET checkpoint_sequence=1,position=10 WHERE org_id=$1 AND checkpoint_sequence IS NULL", org)
	require.ErrorContains(t, err, "requires its live checkpoint transaction")
	current := getPin()
	_, err = purge(restored, org, current)
	require.ErrorContains(t, err, "recovery pin differs", "restored snapshots cannot authorize purge using the newer receipt")
	require.NoError(t, verify(current))
	var signature []byte
	require.NoError(t, pool.QueryRow(ctx, "SELECT signature FROM audit.integrity_checkpoints WHERE org_id=$1 AND sequence=1", org).Scan(&signature))
	_, err = pool.Exec(ctx, "UPDATE audit.integrity_checkpoints SET signature=''::bytea WHERE org_id=$1 AND sequence=1", org)
	require.NoError(t, err)
	require.Error(t, verify(current))
	_, err = maintain()
	require.ErrorContains(t, err, "signed audit evidence")
	var unsealed, missing int64
	require.NoError(t, pool.QueryRow(ctx, "SELECT expired_unsealed,expired_evidence_unavailable FROM audit.integrity_maintenance_status($1)", org).Scan(&unsealed, &missing))
	require.EqualValues(t, 1, unsealed)
	require.EqualValues(t, 1, missing)
	_, err = pool.Exec(ctx, "UPDATE audit.integrity_checkpoints SET signature=$2 WHERE org_id=$1 AND sequence=1", org, append([]byte{0}, signature...))
	require.NoError(t, err)
	require.Error(t, verify(current))
	_, err = maintain()
	require.ErrorContains(t, err, "signed audit evidence")
	_, err = pool.Exec(ctx, "UPDATE audit.integrity_checkpoints SET signature=$2 WHERE org_id=$1 AND sequence=1", org, signature)
	require.NoError(t, err)

	tx, err := maint.Begin(ctx)
	require.NoError(t, err)
	require.NoError(t, tx.QueryRow(ctx, call, org).Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, tx.Rollback(ctx))
	count, err = maintain()
	require.NoError(t, err)
	require.Equal(t, 1, count)
	var who string
	require.NoError(t, pool.QueryRow(ctx, "SELECT performed_by FROM audit_integrity_control.retention_runs WHERE org_id=$1 AND removed=1", org).Scan(&who))
	require.Equal(t, login, who)
	_, err = maintain()
	require.ErrorContains(t, err, "recovery pin differs", "a committed purge consumes the authorized fence")
	var retained int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_logs WHERE id=ANY($1::bigint[])", []int64{removeID, keepID, legacyID}).Scan(&retained))
	require.Equal(t, 2, retained)
	_, err = pool.Exec(ctx, "INSERT INTO audit_integrity_control.operators VALUES($1::text::regrole,$2)", loginSQL, other)
	require.NoError(t, err)
	require.NoError(t, maint.QueryRow(ctx, call, other).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, repo.UpsertRetention(ctx, &repository.AuditRetention{OrgID: other, RetentionDays: 90}))
	require.NoError(t, maint.QueryRow(ctx, call, other).Scan(&count))
	require.Equal(t, 1, count)

	var cp merkle.AuditV2Checkpoint
	require.NoError(t, pool.QueryRow(ctx, "SELECT envelope,signature,public_key FROM audit.integrity_checkpoints WHERE org_id=$1 AND sequence=1", org).
		Scan(&cp.Envelope, &cp.Signature, &cp.PublicKey))
	members, err := pool.Query(ctx, `SELECT event_id,digest,captured_at_cutover FROM audit.integrity_members
		WHERE org_id=$1 AND checkpoint_sequence=1 ORDER BY position`, org)
	require.NoError(t, err)
	collected, err := pgx.CollectRows(members, pgx.RowToStructByPos[merkle.AuditV2Member])
	require.NoError(t, err)
	require.NoError(t, merkle.VerifyAuditV2Membership(cp, collected, removeID, nil, trust))
	require.NoError(t, merkle.VerifyAuditV2Membership(cp, collected, removeID, &merkle.AuditV2Event{
		Org: org, ID: removeID, CreatedAt: age, EventID: "old", Action: "test.action", Status: "success",
	}, trust), "a separately retained record still verifies")
}

func cloneAuditFixture(t *testing.T, source *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	name := "audit_restore_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	source.Reset()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE "+pgx.Identifier{source.Config().ConnConfig.Database}.Sanitize())
	require.NoError(t, err)
	t.Cleanup(func() {
		defer admin.Close()
		_, err := admin.Exec(context.Background(), "DROP DATABASE "+quoted+" WITH (FORCE)")
		require.NoError(t, err)
	})
	cfg := source.Config()
	cfg.ConnConfig.Database = name
	restored, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(restored.Close)
	return restored
}
