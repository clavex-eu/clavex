package db

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestEntityProjectionUpgradeAndReplay(t *testing.T) {
	ctx := t.Context()
	pool := lineageTestPool(t)
	require.NoError(t, MigrateTo(pool, 223))
	org := projectionTestOrg(t, ctx, pool)
	repo := repository.NewEntityEventsRepository(pool)
	require.NoError(t, repo.Append(ctx, repository.AppendParams{
		OrgID: org, EntityType: "user", EntityID: "existing", EventType: "user.updated",
		Payload: map[string]any{"retained": true, "number": int64(9007199254740993)},
	}))
	_, err := pool.Exec(ctx, `UPDATE identity.entity_events_projection_v2
		SET completed_revision=source_revision, state='{"legacy":true}', last_event_id=9999
		WHERE org_id=$1 AND entity_type='user' AND entity_id='existing' `, org)
	require.NoError(t, err)
	require.NoError(t, Migrate(pool))
	require.NoError(t, CheckSchemaAdmission(pool))

	legacy, err := repo.GetProjection(ctx, org, "user", "existing")
	require.NoError(t, err)
	require.Nil(t, legacy)

	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, org, "existing")
	var version, completed, source int
	require.NoError(t, pool.QueryRow(ctx, `SELECT checkpoint_version, completed_revision, source_revision
		FROM identity.entity_events_projection_v2 WHERE org_id=$1`, org).Scan(&version, &completed, &source))
	require.Equal(t, []int{2, 1, 1}, []int{version, completed, source})
}

func TestEntityProjectionLateCommitsAndFailure(t *testing.T) {
	ctx := t.Context()
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	org, otherOrg := projectionTestOrg(t, ctx, pool), projectionTestOrg(t, ctx, pool)
	repo := repository.NewEntityEventsRepository(pool)

	// A reserves its ID before B. B commits and is projected first. A then
	// inserts into the same stream with the reserved ID. Its independent field
	// must appear, while B remains the winner for fields both events modify.
	late, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer late.Rollback(ctx)
	var lowID int64
	require.NoError(t, late.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('identity.entity_events','id'))`).Scan(&lowID))
	params := repository.AppendParams{
		OrgID: org, EntityType: "user", EntityID: "shared-id", EventType: "user.updated",
		Payload: map[string]any{"status": "disabled", "number": int64(9007199254740993)},
	}
	require.NoError(t, repo.Append(ctx, params))
	projectOne(t, ctx, repo)
	_, err = late.Exec(ctx, `INSERT INTO identity.entity_events
		(id,org_id,entity_type,entity_id,event_type,payload,occurred_at)
		VALUES($1,$2,'user','shared-id','user.updated','{"status":"active","late":true}',now())`, lowID, org)
	require.NoError(t, err)
	require.NoError(t, late.Commit(ctx))

	params.OrgID, params.Payload = otherOrg, map[string]any{"status": "active"}
	require.NoError(t, repo.Append(ctx, params))
	for range 2 {
		projectOne(t, ctx, repo)
	}
	for _, tenant := range []uuid.UUID{org, otherOrg} {
		assertProjectionReplay(t, ctx, pool, tenant, "shared-id")
	}
	projected, err := repo.GetProjection(ctx, org, "user", "shared-id")
	require.NoError(t, err)
	require.Equal(t, "disabled", projected.State["status"])
	require.Equal(t, true, projected.State["late"])
	require.EqualValues(t, 2, projected.CompletedRevision)
	require.Greater(t, projected.LastEventID, lowID)
	other, err := repo.GetProjection(ctx, otherOrg, "user", "shared-id")
	require.NoError(t, err)
	require.NotContains(t, other.State, "late")

	open, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer open.Rollback(ctx)
	params.EntityID = "uncommitted"
	require.NoError(t, repo.AppendTx(ctx, open, params))
	params.EntityID = "committed-first"
	require.NoError(t, repo.Append(ctx, params))
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, otherOrg, "committed-first")
	require.NoError(t, open.Commit(ctx))
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, otherOrg, "uncommitted")

	// Malformed fold input is deferred and does not advance completion even
	// though a later independent key succeeds in the same worker cycle.
	_, err = pool.Exec(ctx, `INSERT INTO identity.entity_events
		(org_id,entity_type,entity_id,event_type,event_version,payload,occurred_at)
		VALUES($1,'user','unsupported','user.updated',99,'{"blocked":true}',now())`, org)
	require.NoError(t, err)
	ok, err := repo.ProjectNextEntity(ctx)
	require.True(t, ok)
	require.ErrorContains(t, err, "unsupported entity event version")
	params.OrgID, params.EntityID = org, "independent"
	require.NoError(t, repo.Append(ctx, params))
	projectOne(t, ctx, repo)
	var completed int
	var deferred bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT completed_revision, due_at>now() FROM identity.entity_events_projection_v2
		WHERE org_id=$1 AND entity_id='unsupported'`, org).Scan(&completed, &deferred))
	require.Zero(t, completed)
	require.True(t, deferred)
	empty, err := repo.GetProjection(ctx, org, "user", "unsupported")
	require.NoError(t, err)
	require.Nil(t, empty)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	params.EntityID = "rolled-back"
	require.NoError(t, repo.AppendTx(ctx, tx, params))
	require.NoError(t, tx.Rollback(ctx))
	ok, err = repo.ProjectNextEntity(ctx)
	require.NoError(t, err)
	require.False(t, ok)

	// Replaying the same journal keeps source coverage and the folded result.
	var accepted bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT identity.request_entity_projection_rebuild($1,'user','shared-id')`, org).Scan(&accepted))
	require.True(t, accepted)
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, org, "shared-id")
}

func TestEntityProjectionOwnershipAndRestrictedRole(t *testing.T) {
	ctx := t.Context()
	role := pgx.Identifier{"projection_" + uuid.NewString()}.Sanitize()
	var admin *pgxpool.Pool
	t.Cleanup(func() {
		if admin != nil {
			defer admin.Close()
			_, err := admin.Exec(context.Background(), "DROP ROLE "+role)
			require.NoError(t, err)
		}
	})
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	a, b := projectionTestOrg(t, ctx, pool), projectionTestOrg(t, ctx, pool)
	_, err := pool.Exec(ctx, "CREATE ROLE "+role+" NOSUPERUSER NOCREATEDB NOCREATEROLE")
	require.NoError(t, err)
	admin, err = pgxpool.New(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	_, err = pool.Exec(ctx, fmt.Sprintf(`
		GRANT USAGE ON SCHEMA identity TO %[1]s;
		GRANT SELECT, INSERT ON identity.entity_events TO %[1]s;
		GRANT USAGE ON SEQUENCE identity.entity_events_id_seq TO %[1]s;
		GRANT SELECT ON identity.entity_projection_work TO %[1]s;
		GRANT SELECT, INSERT, UPDATE ON identity.entity_events_projection_v2 TO %[1]s;`, role))
	require.NoError(t, err)

	cfg := pool.Config()
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	repo := repository.NewEntityEventsRepository(runtime)
	for _, id := range []uuid.UUID{a, b} {
		require.NoError(t, repo.Append(ctx, repository.AppendParams{
			OrgID: id, EntityType: "user", EntityID: "same", EventType: "user.updated",
			Payload: map[string]any{"success": true},
		}))
	}
	_, err = runtime.Exec(ctx, "DELETE FROM identity.entity_events")
	require.ErrorContains(t, err, "permission denied")
	_, err = runtime.Exec(ctx, "TRUNCATE identity.entity_events_projection_v2")
	require.ErrorContains(t, err, "permission denied")
	_, err = runtime.Exec(ctx, "DELETE FROM identity.entity_projection_work")
	require.ErrorContains(t, err, "permission denied")

	dead, err := runtime.Begin(ctx)
	require.NoError(t, err)
	defer dead.Rollback(ctx)
	var pid uint32
	require.NoError(t, dead.QueryRow(ctx, `
		SELECT pg_backend_pid() FROM identity.entity_events_projection_v2
		WHERE org_id=$1 FOR NO KEY UPDATE`, a).Scan(&pid))
	// The first owner's tentative output and completion are invisible. A
	// different tenant can finish while this one is still claimed.
	_, err = dead.Exec(ctx, `UPDATE identity.entity_events_projection_v2
		SET state='{"interrupted":true}', completed_revision=source_revision, processed_revision=source_revision WHERE org_id=$1`, a)
	require.NoError(t, err)
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, b, "same")
	pending, err := repo.GetProjection(ctx, a, "user", "same")
	require.NoError(t, err)
	require.Nil(t, pending)

	var killed bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT pg_terminate_backend($1, 3000)", pid).Scan(&killed))
	require.True(t, killed)
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, a, "same")
	_, err = dead.Exec(ctx, `UPDATE identity.entity_events_projection_v2 SET state='{}' WHERE org_id=$1`, a)
	require.Error(t, err)
	assertProjectionReplay(t, ctx, pool, a, "same")

	require.NoError(t, repo.Append(ctx, repository.AppendParams{
		OrgID: a, EntityType: "user", EntityID: "same", EventType: "user.updated",
		Payload: map[string]any{"parallel": true},
	}))
	type outcome struct {
		claimed bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			claimed, err := repo.ProjectNextEntity(ctx)
			results <- outcome{claimed, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	require.NotEqual(t, first.claimed, second.claimed)
	assertProjectionReplay(t, ctx, pool, a, "same")

	_, err = pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1", a)
	require.NoError(t, err)
	deleted, err := repo.GetProjection(ctx, a, "user", "same")
	require.NoError(t, err)
	require.Nil(t, deleted)
	assertProjectionReplay(t, ctx, pool, b, "same")
}

func TestEntityProjectionPagedRebuildAndExactCoverage(t *testing.T) {
	ctx := t.Context()
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	org := projectionTestOrg(t, ctx, pool)
	repo := repository.NewEntityEventsRepository(pool)
	sourcePool, err := pgxpool.NewWithConfig(ctx, pool.Config())
	require.NoError(t, err)
	defer sourcePool.Close()
	late, err := sourcePool.Begin(ctx)
	require.NoError(t, err)
	defer late.Rollback(ctx)
	var oldID int64
	require.NoError(t, late.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('identity.entity_events','id'))`).Scan(&oldID))

	_, err = pool.Exec(ctx, `INSERT INTO identity.entity_events(org_id,entity_type,entity_id,event_type,occurred_at,payload)
		SELECT $1,'user','paged','synthetic',now(),jsonb_build_object('value', n, 'nullable', NULL)
		FROM generate_series(1,600) n`, org)
	require.NoError(t, err)
	var rebuild bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT identity.request_entity_projection_rebuild($1,'user','paged')`, org).Scan(&rebuild))
	require.True(t, rebuild)
	projectOne(t, ctx, repo)
	var processed, complete int
	require.NoError(t, pool.QueryRow(ctx, `SELECT processed_revision, completed_revision
		FROM identity.entity_events_projection_v2 WHERE org_id=$1 AND entity_id='paged'`, org).Scan(&processed, &complete))
	require.Equal(t, []int{256, 0}, []int{processed, complete})
	view, err := repo.GetProjection(ctx, org, "user", "paged")
	require.NoError(t, err)
	require.Nil(t, view, "staging a rebuild must not expose a partial historical view")

	// Remove one selected journal entry as a controlled corruption witness.
	// Coverage and state stay at the previous durable page until it is restored.
	var missingID int64
	require.NoError(t, pool.QueryRow(ctx, `DELETE FROM identity.entity_projection_work
		WHERE org_id=$1 AND entity_id='paged' AND revision=257 RETURNING event_id`, org).Scan(&missingID))
	ok, err := repo.ProjectNextEntity(ctx)
	require.True(t, ok)
	require.ErrorContains(t, err, "journal page incomplete")
	require.NoError(t, pool.QueryRow(ctx, `SELECT processed_revision FROM identity.entity_events_projection_v2
		WHERE org_id=$1 AND entity_id='paged'`, org).Scan(&processed))
	require.Equal(t, 256, processed)
	_, err = pool.Exec(ctx, `INSERT INTO identity.entity_projection_work(event_id,org_id,entity_type,entity_id,revision)
		VALUES($1,$2,'user','paged',257)`, missingID, org)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE identity.entity_events_projection_v2 SET due_at=now()
		WHERE org_id=$1 AND entity_id='paged'`, org)
	require.NoError(t, err)

	// A new worker resumes the durable staged page. A late commit transfers
	// an independent key but cannot overwrite later values of the same key.
	pool.Reset()
	repo = repository.NewEntityEventsRepository(pool)
	projectOne(t, ctx, repo)
	_, err = late.Exec(ctx, `INSERT INTO identity.entity_events(id,org_id,entity_type,entity_id,event_type,occurred_at,payload)
		VALUES($1,$2,'user','paged','synthetic',now(),'{"value":-1,"late":true}')`, oldID, org)
	require.NoError(t, err)
	require.NoError(t, late.Commit(ctx))
	for i := range 5 {
		require.NoError(t, repo.Append(ctx, repository.AppendParams{
			OrgID: org, EntityType: "user", EntityID: "paged", EventType: "synthetic",
			Payload: map[string]any{"arriving": i},
		}))
	}
	projectOne(t, ctx, repo)
	assertProjectionReplay(t, ctx, pool, org, "paged")
	view, err = repo.GetProjection(ctx, org, "user", "paged")
	require.NoError(t, err)
	require.EqualValues(t, 606, view.CompletedRevision)
	require.Equal(t, true, view.State["late"])
	require.Equal(t, "600", fmt.Sprint(view.State["value"]))
	require.Nil(t, view.State["nullable"])
	_, err = pool.Exec(ctx, `INSERT INTO identity.entity_events(id,org_id,entity_type,entity_id,event_type,occurred_at,payload)
		VALUES($1,$2,'user','paged','synthetic',now(),'{}') ON CONFLICT(id) DO NOTHING`, oldID, org)
	require.NoError(t, err)
	ok, err = repo.ProjectNextEntity(ctx)
	require.NoError(t, err)
	require.False(t, ok, "all admitted ordinals have already completed")

	// Witness a real SQL timeout on a larger page and re-admit a smaller
	// attempt under a fresh transaction. No part of the failed page is kept.
	_, err = pool.Exec(ctx, `CREATE FUNCTION identity.test_projection_page_pressure() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
		  IF NEW.processed_revision - OLD.processed_revision > 128 THEN PERFORM pg_sleep(2); END IF;
		  RETURN NEW;
		END $$;
		CREATE TRIGGER test_projection_page_pressure BEFORE UPDATE ON identity.entity_events_projection_v2
		FOR EACH ROW EXECUTE FUNCTION identity.test_projection_page_pressure()`)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT identity.request_entity_projection_rebuild($1,'user','paged')`, org).Scan(&rebuild))
	require.True(t, rebuild)
	ok, err = repo.ProjectNextEntity(ctx)
	require.True(t, ok)
	require.ErrorContains(t, err, "statement timeout")
	var pageLimit int
	require.NoError(t, pool.QueryRow(ctx, `SELECT processed_revision,page_limit FROM identity.entity_events_projection_v2
		WHERE org_id=$1 AND entity_id='paged'`, org).Scan(&processed, &pageLimit))
	require.Equal(t, []int{0, 128}, []int{processed, pageLimit})
	for range 5 {
		projectOne(t, ctx, repo)
	}
	assertProjectionReplay(t, ctx, pool, org, "paged")
	require.NoError(t, pool.QueryRow(ctx, `SELECT page_limit FROM identity.entity_events_projection_v2
		WHERE org_id=$1 AND entity_id='paged'`, org).Scan(&pageLimit))
	require.Equal(t, 256, pageLimit)
}

func projectionTestOrg(t *testing.T, ctx context.Context, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	org := uuid.New()
	_, err := pool.Exec(ctx, "INSERT INTO identity.organizations(id,name,slug) VALUES($1,'projection fixture',$2)", org, org.String())
	require.NoError(t, err)
	return org
}

func projectOne(t *testing.T, ctx context.Context, repo *repository.EntityEventsRepository) {
	t.Helper()
	ok, err := repo.ProjectNextEntity(ctx)
	require.NoError(t, err)
	require.True(t, ok)
}

// The oracle has no queue, fold or checkpoint state. PostgreSQL independently
// takes the highest retained event ID per top-level key over a complete stream.
func assertProjectionReplay(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org uuid.UUID, entityID string) {
	t.Helper()
	var equivalent bool
	require.NoError(t, pool.QueryRow(ctx, `
		WITH fields AS (
		  SELECT DISTINCT ON (field.key) field.key, field.value
		  FROM identity.entity_events e CROSS JOIN LATERAL jsonb_each(e.payload) field
		  WHERE e.org_id=$1 AND e.entity_type='user' AND e.entity_id=$2
		  ORDER BY field.key,e.id DESC
		)
		SELECT p.state = (SELECT jsonb_object_agg(key,value) FROM fields)
		  AND p.completed_revision=p.source_revision
		FROM identity.entity_events_projection_v2 p
		WHERE p.org_id=$1 AND p.entity_type='user' AND p.entity_id=$2`, org, entityID).Scan(&equivalent))
	require.True(t, equivalent)
}
