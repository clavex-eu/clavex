package scimpush

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestSCIMReleaseBinding(t *testing.T) {
	pool := scimWorkerTestPool(t)
	ctx := t.Context()
	org := uuid.New()
	_, err := pool.Exec(ctx, "INSERT INTO organizations (id,slug,name) VALUES ($1,'release-binding','Release binding')", org)
	require.NoError(t, err)
	configs := repository.NewScimPushRepositoryWithEnc(pool, crypto.NewEncryptor("fixture only"))
	receipts := repository.NewScimPushDeliveryRepository(pool)
	inbound := repository.NewUserRepository(pool).WithSCIMDelivery(true)
	admin := repository.NewUserRepository(pool).WithSCIMDelivery(false)
	var calls atomic.Int32
	var loseReply atomic.Bool
	var redirect atomic.Bool
	var oldPayload atomic.Bool
	var deleteOnReceipt atomic.Bool
	var updateOnReceipt atomic.Bool
	var signalSlow atomic.Bool
	slowStarted := make(chan struct{}, 1)
	slowRelease := make(chan struct{})
	releaseSlow := sync.OnceFunc(func() { close(slowRelease) })
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var user scimUser
		if r.Method == http.MethodPut {
			if err := json.NewDecoder(r.Body).Decode(&user); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			oldPayload.Store(user.Name != nil && user.Name.GivenName == "released")
		}
		if redirect.Load() {
			http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
			return
		}
		if signalSlow.Swap(false) {
			slowStarted <- struct{}{}
			select {
			case <-slowRelease:
			case <-r.Context().Done():
				return
			}
		}
		if updateOnReceipt.Swap(false) {
			id, parseErr := uuid.Parse(strings.TrimPrefix(r.URL.Path, "/Users/"))
			later := "new strict revision"
			if parseErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, err := admin.Update(r.Context(), id, &later, nil, nil, nil); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		if deleteOnReceipt.Swap(false) {
			id, parseErr := uuid.Parse(strings.TrimPrefix(r.URL.Path, "/Users/"))
			if parseErr != nil || admin.Delete(r.Context(), id) != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		if loseReply.Swap(false) {
			connection, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = connection.Close()
				return
			}
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(receiver.Close)
	t.Cleanup(releaseSlow)
	cfg, err := configs.Create(ctx, org, "original", receiver.URL, "fixture-bearer", AllEvents)
	require.NoError(t, err)
	worker := New(configs, receipts).WithOperatorHTTPClient(receiver.Client())
	patchName := func(name string) *string { return &name }
	makeUser := func(email string) *models.User {
		t.Helper()
		u, err := inbound.Create(ctx, org, email, patchName("released"), nil)
		require.NoError(t, err)
		return u
	}
	claim := func() (pgx.Tx, repository.SCIMPending) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		p, err := configs.NextPending(ctx, tx)
		if err != nil {
			_ = tx.Rollback(ctx)
		}
		require.NoError(t, err)
		return tx, p
	}
	send := func() {
		t.Helper()
		worked, err := worker.deliverNext(ctx, pool)
		require.NoError(t, err)
		require.True(t, worked)
	}
	due := func() {
		t.Helper()
		_, err := pool.Exec(ctx, "UPDATE identity.scim_push_pending SET due_at=now()")
		require.NoError(t, err)
	}
	clearFixture := func() {
		t.Helper()
		_, err := pool.Exec(ctx, "DELETE FROM identity.scim_push_pending WHERE config_id=$1", cfg.ID)
		require.NoError(t, err)
	}

	t.Run("strict and operator admissions between claim and release", func(t *testing.T) {
		u := makeUser("mixed@example.invalid")
		tx, p := claim()
		defer tx.Rollback(ctx)
		require.Equal(t, EventUserCreated, p.Event)
		errs := make(chan error, 2)
		for _, repo := range []*repository.UserRepository{admin, inbound} {
			go func() {
				_, err := repo.Update(ctx, u.ID, patchName("later"), nil, nil, nil)
				errs <- err
			}()
		}
		require.NoError(t, <-errs)
		require.NoError(t, <-errs)
		a, err := configs.ReleasePending(ctx, tx, p)
		require.NoError(t, err)
		require.False(t, a.Operator, "old creation cannot authorise current mixed-origin payload")
		var current models.User
		require.NoError(t, json.Unmarshal(a.Subject, &current))
		require.Equal(t, "later", *current.FirstName)
		_, err = worker.deliver(ctx, tx, p)
		require.NoError(t, err)
		require.NoError(t, tx.Commit(ctx))
		require.Zero(t, calls.Load())
		send()
		require.Zero(t, calls.Load(), "same-event coalescing retains the strict client")
		clearFixture()
	})

	t.Run("committed edit between materialisation and HTTP", func(t *testing.T) {
		u := makeUser("materialised@example.invalid")
		tx, pending := claim()
		defer tx.Rollback(ctx)
		released, err := configs.ReleasePending(ctx, tx, pending)
		require.NoError(t, err)
		require.True(t, released.Operator)
		sender := *worker
		sender.client = sender.operatorHTTPClient
		sendReleased, err := sender.prepareSend(ctx, pending, &released)
		require.NoError(t, err)
		require.NotNil(t, sendReleased)
		_, err = admin.Update(ctx, u.ID, patchName("strict after release"), nil, nil, nil)
		require.NoError(t, err)
		status, err := sendReleased()
		require.NoError(t, err)
		require.Equal(t, http.StatusNoContent, *status)
		require.True(t, oldPayload.Load(), "HTTP uses only the payload authorised at release")
		require.EqualValues(t, 1, calls.Swap(0))
		require.NoError(t, tx.Rollback(ctx))
		clearFixture()
	})

	t.Run("endpoint mutation and explicit retry", func(t *testing.T) {
		u := makeUser("moved@example.invalid")
		tx, p := claim()
		defer tx.Rollback(ctx)
		changed := receiver.URL + "/replacement"
		_, err := configs.Update(ctx, org, cfg.ID, repository.UpdateScimPushParams{EndpointURL: &changed})
		require.ErrorIs(t, err, repository.ErrCredentialRebind)
		unchanged, err := configs.GetByID(ctx, cfg.ID)
		require.NoError(t, err)
		require.Equal(t, receiver.URL, unchanged.EndpointURL)
		require.True(t, unchanged.BearerToken == "fixture-bearer")

		// Move only after explicitly binding a new synthetic credential.
		replacement := "fixture-replacement"
		_, err = configs.Update(ctx, org, cfg.ID, repository.UpdateScimPushParams{EndpointURL: &changed, BearerToken: &replacement})
		require.NoError(t, err)
		outcome, err := worker.deliver(ctx, tx, p)
		require.NoError(t, err)
		require.Equal(t, "exhausted", outcome)
		require.NoError(t, tx.Commit(ctx))
		require.Zero(t, calls.Load())
		require.NoError(t, configs.QueueRetry(ctx, org, cfg.ID, u.ID, EventUserCreated))
		send()
		require.Zero(t, calls.Load(), "explicit retry cannot infer relaxed origin after destination change")
		restored := "fixture-bearer"
		_, err = configs.Update(ctx, org, cfg.ID, repository.UpdateScimPushParams{EndpointURL: &receiver.URL, BearerToken: &restored})
		require.NoError(t, err)
		clearFixture()
	})

	t.Run("lost response and durable replay", func(t *testing.T) {
		makeUser("lost@example.invalid")
		loseReply.Store(true)
		send()
		require.EqualValues(t, 1, calls.Swap(0))
		due()
		worker = New(configs, receipts).WithOperatorHTTPClient(receiver.Client()) // new process ownership
		send()
		require.EqualValues(t, 1, calls.Swap(0))
		require.True(t, oldPayload.Load())
	})

	t.Run("after-release mutation does not replace authorised payload", func(t *testing.T) {
		makeUser("released@example.invalid")
		deleteOnReceipt.Store(true)
		send()
		require.EqualValues(t, 1, calls.Swap(0))
		require.True(t, oldPayload.Load())
		var pending int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM identity.scim_push_pending WHERE event=$1", EventUserDeactivated).Scan(&pending))
		require.Equal(t, 1, pending, "ack of released PUT cannot clear the new deletion intent")
		send()
		require.Zero(t, calls.Load(), "the deletion was strictly admitted")
		clearFixture()
	})

	t.Run("compare and acknowledge only the released revision", func(t *testing.T) {
		u := makeUser("ack@example.invalid")
		send()
		calls.Store(0)
		_, err := inbound.Update(ctx, u.ID, patchName("released"), nil, nil, nil)
		require.NoError(t, err)
		tx, before := claim()
		require.NoError(t, tx.Rollback(ctx))
		updateOnReceipt.Store(true)
		send()
		require.EqualValues(t, 1, calls.Swap(0))
		require.True(t, oldPayload.Load())
		tx, after := claim()
		defer tx.Rollback(ctx)
		require.NotEqual(t, before.Revision, after.Revision)
		a, err := configs.ReleasePending(ctx, tx, after)
		require.NoError(t, err)
		require.False(t, a.Operator)
		require.NoError(t, tx.Rollback(ctx))
		clearFixture()
	})

	t.Run("slow recipient owns one connection and serialises the fleet", func(t *testing.T) {
		fast, err := configs.Create(ctx, org, "fast", receiver.URL, "fixture-bearer", AllEvents)
		require.NoError(t, err)
		u := makeUser("slow@example.invalid")
		_, err = pool.Exec(ctx, "UPDATE identity.scim_push_pending SET due_at=now()-interval '2 seconds' WHERE config_id=$1 AND subject_id=$2", cfg.ID, u.ID)
		require.NoError(t, err)
		signalSlow.Store(true)
		heldBefore := pool.Stat().AcquiredConns()
		result := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := worker.deliverNext(ctx, pool)
			result <- err
		}()
		select {
		case <-slowStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("slow receiver never observed the attempt")
		}
		require.EqualValues(t, heldBefore+1, pool.Stat().AcquiredConns())
		peer := New(configs, receipts).WithOperatorHTTPClient(receiver.Client())
		worked, err := peer.deliverNext(ctx, pool)
		require.NoError(t, err)
		require.False(t, worked, "pending fast recipient must not leapfrog the active attempt")
		require.EqualValues(t, 1, calls.Load())
		timer := time.NewTimer(max(0, 450*time.Millisecond-time.Since(start)))
		<-timer.C
		releaseSlow()
		require.NoError(t, <-result)
		delay := time.Since(start)
		send()
		require.EqualValues(t, 2, calls.Swap(0))
		require.NoError(t, configs.Delete(ctx, org, fast.ID))
		t.Logf("one additional acquired PostgreSQL connection; second destination waited at least %s", delay)
	})

	t.Run("redirect and ambiguous pre-upgrade intent", func(t *testing.T) {
		u := makeUser("redirect@example.invalid")
		redirect.Store(true)
		send()
		redirect.Store(false)
		require.EqualValues(t, 1, calls.Swap(0))
		_, err := pool.Exec(ctx, `
		    UPDATE identity.scim_push_pending SET recipient_revision=NULL, attempts=0, due_at=$2
		    WHERE subject_id=$1`, u.ID, time.Now())
		require.NoError(t, err)
		send()
		require.Zero(t, calls.Load())
		var attempts int
		require.NoError(t, pool.QueryRow(ctx, "SELECT attempts FROM identity.scim_push_pending WHERE subject_id=$1", u.ID).Scan(&attempts))
		require.Equal(t, maxAttempts, attempts)
	})
}
