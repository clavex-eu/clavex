package scimpush

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/db"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func scimWorkerTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("existing integration PostgreSQL required")
	}
	admin, err := pgxpool.New(t.Context(), dsn)
	require.NoError(t, err)
	name := "scim_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(t.Context(), "CREATE DATABASE "+quoted)
	require.NoError(t, err)
	t.Cleanup(func() {
		defer admin.Close()
		_, err := admin.Exec(context.Background(), "DROP DATABASE "+quoted+" WITH (FORCE)")
		require.NoError(t, err)
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.Database = name
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	require.NoError(t, db.Migrate(pool))
	return pool
}

func TestSCIMDeliveryLifecycle(t *testing.T) {
	pool := scimWorkerTestPool(t)
	ctx := t.Context()
	orgA, orgB := uuid.New(), uuid.New()
	_, err := pool.Exec(ctx, "INSERT INTO organizations (id,slug,name) VALUES ($1,'scim-a','Tenant A'),($2,'scim-b','Tenant B')", orgA, orgB)
	require.NoError(t, err)
	var (
		mu       sync.Mutex
		requests []string
		status   = http.StatusServiceUnavailable
		block    bool
	)
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		reply, wait := status, block
		mu.Unlock()
		if wait {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(reply)
	}))
	t.Cleanup(receiver.Close)
	t.Cleanup(func() { close(release) })
	configs := repository.NewScimPushRepositoryWithEnc(pool, crypto.NewEncryptor("fixture-only"))
	cfgA, err := configs.Create(ctx, orgA, "tenant-a", receiver.URL+"/a", "secret-a", AllEvents)
	require.NoError(t, err)
	_, err = configs.Create(ctx, orgB, "tenant-b", receiver.URL+"/b", "secret-b", AllEvents)
	require.NoError(t, err)
	users := repository.NewUserRepository(pool).WithSCIMDelivery(true)
	groups := repository.NewGroupRepository(pool).WithSCIMDelivery()
	deliveries := repository.NewScimPushDeliveryRepository(pool)
	sender := func() *Pusher {
		return New(configs, deliveries).WithOperatorHTTPClient(receiver.Client())
	}
	send := func() {
		t.Helper()
		worked, err := sender().deliverNext(ctx, pool)
		require.NoError(t, err)
		require.True(t, worked)
	}
	due := func() {
		t.Helper()
		_, err := pool.Exec(ctx, "UPDATE identity.scim_push_pending SET due_at=now()")
		require.NoError(t, err)
	}
	setReply := func(code int, wait bool) {
		mu.Lock()
		status, block = code, wait
		mu.Unlock()
	}
	requestCtx, cancel := context.WithCancel(ctx)
	user, err := users.Create(requestCtx, orgA, "test@example.invalid", nil, nil)
	cancel()
	require.NoError(t, err)
	send()
	var attempts int
	require.NoError(t, pool.QueryRow(ctx, "SELECT attempts FROM identity.scim_push_pending WHERE subject_id=$1", user.ID).Scan(&attempts))
	require.Equal(t, 1, attempts)
	worked, err := sender().deliverNext(ctx, pool)
	require.NoError(t, err)
	require.False(t, worked, "failed delivery must observe its retry deadline")

	// Losing the sender during HTTP leaves the pending row for a new worker.
	due()
	setReply(http.StatusOK, true)
	sendCtx, stop := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() {
		_, err := sender().deliverNext(sendCtx, pool)
		stopped <- err
	}()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		stop()
		t.Fatal("request did not reach receiver")
	}
	worked, err = sender().deliverNext(ctx, pool)
	require.NoError(t, err)
	require.False(t, worked, "a second replica must not send concurrently")
	stop()
	require.ErrorIs(t, <-stopped, context.Canceled)
	setReply(http.StatusOK, false)
	send()

	name := "new"
	_, err = users.Update(ctx, user.ID, &name, nil, nil, nil)
	require.NoError(t, err)
	setReply(http.StatusServiceUnavailable, false)
	send()
	require.NoError(t, users.Delete(ctx, user.ID))
	setReply(http.StatusOK, false)
	send() // deletion runs while the older update is backing off
	due()
	send() // old update is discarded, never PUT after deactivation
	require.ErrorIs(t, configs.QueueRetry(ctx, orgB, cfgA.ID, user.ID, EventUserCreated), pgx.ErrNoRows)
	worked, err = sender().deliverNext(ctx, pool)
	require.NoError(t, err)
	require.False(t, worked, "tenant B cannot schedule a retry for tenant A")

	group, err := groups.Create(ctx, orgA, "SCIM fixture", "")
	require.NoError(t, err)
	send()
	require.NoError(t, groups.Delete(ctx, group.ID))
	send()
	mu.Lock()
	got := append([]string(nil), requests...)
	mu.Unlock()
	userPath := "/a/Users/" + user.ID.String() + " Bearer secret-a"
	groupPath := "/a/Groups/" + group.ID.String() + " Bearer secret-a"
	require.Equal(t, []string{
		"PUT " + userPath, "PUT " + userPath, "PUT " + userPath, "PUT " + userPath, "PATCH " + userPath,
		"PUT " + groupPath, "DELETE " + groupPath,
	}, got)
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM identity.scim_push_pending").Scan(&count))
	require.Zero(t, count)
	logs, err := deliveries.ListDeliveries(ctx, orgA, cfgA.ID, 50)
	require.NoError(t, err)
	require.Len(t, logs, 6, "cancelled and superseded attempts have no committed receipt")

	// The inbound/manual operator override must not relax admin requests.
	adminUsers := repository.NewUserRepository(pool).WithSCIMDelivery(false)
	adminUser, err := adminUsers.Create(ctx, orgA, "strict@example.invalid", nil, nil)
	require.NoError(t, err)
	send()
	mu.Lock()
	actualRequests := len(requests)
	mu.Unlock()
	require.Equal(t, len(got), actualRequests)
	require.NoError(t, pool.QueryRow(ctx, "SELECT attempts FROM identity.scim_push_pending WHERE subject_id=$1", adminUser.ID).Scan(&attempts))
	require.Equal(t, 1, attempts)
}

type deliveryTxProbe struct {
	pgx.Tx
	commitErr, rollbackErr        error
	commits, cleanups             int
	cleanupActive, cleanupBounded bool
}

func (p *deliveryTxProbe) Commit(ctx context.Context) error {
	p.commits++
	return p.commitErr
}
func (p *deliveryTxProbe) Rollback(ctx context.Context) error {
	p.cleanups++
	p.cleanupActive = ctx.Err() == nil
	_, p.cleanupBounded = ctx.Deadline()
	return p.rollbackErr
}

func TestDeliveryTransactionRecovery(t *testing.T) {
	storeErr := io.ErrUnexpectedEOF
	for _, tc := range []struct {
		name                         string
		cancel                       bool
		send, commit, rollback, want error
		commits                      int
	}{
		{"success", false, nil, nil, pgx.ErrTxClosed, nil, 1},
		{"cancel-in-flight", true, context.Canceled, nil, nil, context.Canceled, 0},
		{"cancel-before-commit", true, nil, nil, nil, context.Canceled, 0},
		{"store-unavailable", false, storeErr, nil, nil, storeErr, 0},
		{"cleanup-uncertain", true, context.Canceled, nil, storeErr, context.Canceled, 0},
		{"commit-uncertain", false, nil, storeErr, pgx.ErrTxClosed, storeErr, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := &deliveryTxProbe{commitErr: tc.commit, rollbackErr: tc.rollback}
			err := runDeliveryTx(ctx, p, func(tx pgx.Tx) error {
				require.Same(t, p, tx)
				if tc.cancel {
					cancel()
				}
				return tc.send
			})
			require.ErrorIs(t, err, tc.want)
			if tc.rollback == storeErr {
				require.ErrorIs(t, err, storeErr)
			}
			require.Equal(t, tc.commits, p.commits)
			require.Equal(t, 1, p.cleanups)
			require.True(t, p.cleanupActive)
			require.True(t, p.cleanupBounded)
		})
	}
}
