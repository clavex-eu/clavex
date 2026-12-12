package handler

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type failedRevocationCache struct{ redis.UniversalClient }

func (r failedRevocationCache) Set(ctx context.Context, key string, value interface{}, ttl time.Duration) *redis.StatusCmd {
	cmd := redis.NewStatusCmd(ctx)
	cmd.SetErr(errors.New("isolated cache write failure"))
	return cmd
}

func authorityEvents(t *testing.T, f *delegationFixture) int {
	t.Helper()
	var n int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1 AND action IN ('proof.issued','proof.redeemed')`, f.binding.ID).Scan(&n))
	return n
}
func parentJTI(t *testing.T, f *delegationFixture, raw string) (string, time.Time) {
	tc, err := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	_, jti, exp, err := tc.VerifyAccessToken(raw)
	require.NoError(t, err)
	return jti, exp
}
func assertNoAuthority(t *testing.T, f *delegationFixture, parent string, g uuid.UUID, d string) {
	t.Helper()
	before := authorityEvents(t, f)
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {g.String()}, "parent_token": {parent}, "scope": {"read"}}))
	assertDelegationRejected(t, f.redeem(t, d))
	require.Equal(t, before, authorityEvents(t, f), "negative responses must not commit new authority")
}

func TestDelegationDurableParentRevocationSurvivesCacheWriteFailure(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	g := f.consent(t, tokens.AccessToken, cookies)
	d := f.proof(t, tokens.AccessToken, g)
	jti, exp := parentJTI(t, f, tokens.AccessToken)
	store := session.NewStore(failedRevocationCache{f.handler.rdb}).WithDelegationRevocations(f.handler.pool)
	require.Error(t, store.RevokeToken(context.Background(), jti, time.Until(exp)))
	revoked, err := f.handler.store.IsRevoked(context.Background(), jti)
	require.NoError(t, err)
	require.False(t, revoked, "cache propagation intentionally failed")
	assertNoAuthority(t, f, tokens.AccessToken, g, d)
	require.NoError(t, f.handler.store.RevokeToken(context.Background(), jti, time.Until(exp)), "additive revocation is retry safe")
	require.NoError(t, f.handler.rdb.Del(context.Background(), "clavex:revoked:"+jti).Err(), "isolated selective loss, continuity marker retained")
	assertNoAuthority(t, f, tokens.AccessToken, g, d)
}

func TestDelegationSourceFamilyRevocationAndNormalRotation(t *testing.T) {
	for _, kind := range []string{"family", "session", "all_user_sessions"} {
		t.Run(kind, func(t *testing.T) {
			f := newDelegationFixture(t)
			f.approve(t)
			initial, cookies := f.loginConfidential(t)
			g := f.consent(t, initial.AccessToken, cookies)
			rec := f.source(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {initial.RefreshToken}})
			require.Equal(t, 200, rec.Code, rec.Body.String())
			var next oidc.TokenSet
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &next))
			// GC of transient codes is not revocation of the durable source lineage.
			_, gcErr := f.pool.Exec(context.Background(), `DELETE FROM sessions.authorization_codes WHERE org_id=$1 AND client_id=$2`, f.org.ID, f.client.ClientID)
			require.NoError(t, gcErr)
			d := f.proof(t, next.AccessToken, g)
			require.Equal(t, 200, f.redeem(t, d).Code, "normal rotation preserves family authority")
			d = f.proof(t, next.AccessToken, g)
			rt, err := f.handler.tokens.GetByHash(context.Background(), oidc.HashToken(next.RefreshToken))
			require.NoError(t, err)
			switch kind {
			case "family":
				err = f.handler.tokens.RevokeFamilyByID(context.Background(), rt.FamilyID)
			case "session":
				err = f.handler.tokens.RevokeByID(context.Background(), rt.ID)
			case "all_user_sessions":
				err = f.handler.tokens.RevokeAllByUser(context.Background(), rt.OrgID, *rt.UserID)
			}
			require.NoError(t, err)
			assertNoAuthority(t, f, next.AccessToken, g, d)
			assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {g.String()}, "parent_token": {initial.AccessToken}}))
		})
	}
}

// Two real OS processes, distinct pools/caches; one redeems while the other
// handles RFC7009. SQL holds the deferred trigger after the last Redis read.
func TestDelegationMultiProcessSourceRevocationOrdering(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_MULTIPROCESS") != "isolated-only" {
		t.Skip("two OS process opt-in required; SKIP is not PASS")
	}
	f := newDelegationFixture(t)
	f.approve(t)
	key := filepath.Join(t.TempDir(), "synthetic.pem")
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	a, b := *f, *f
	a.server = &httptest.Server{URL: delegationProcess(t, key, f.handler.cfg.Auth.DelegationGateFile)}
	b.server = &httptest.Server{URL: delegationProcess(t, key, f.handler.cfg.Auth.DelegationGateFile)}
	// A normal OAuth-only replica must still participate in durable revocation.
	t.Setenv("CLAVEX_TEST_PROCESS_NO_GATE", "1")
	revoker := a
	revoker.server = &httptest.Server{URL: delegationProcess(t, key, f.handler.cfg.Auth.DelegationGateFile)}
	t.Setenv("CLAVEX_TEST_PROCESS_NO_GATE", "")
	tokens, cookies := a.loginConfidential(t)
	g := a.consent(t, tokens.AccessToken, cookies)
	d := a.proof(t, tokens.AccessToken, g)
	name := "h1_race_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	keyID := time.Now().UnixNano()
	sql := fmt.Sprintf(`CREATE FUNCTION identity.%s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.binding_id='%s'::uuid AND NEW.action='proof.redeemed' THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON identity.delegation_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.%s();`, name, f.binding.ID, keyID, name, name)
	_, err := f.pool.Exec(context.Background(), sql)
	require.NoError(t, err)
	defer func() {
		_, e := f.pool.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER %s ON identity.delegation_events; DROP FUNCTION identity.%s()`, name, name))
		require.NoError(t, e)
	}()
	conn, err := f.pool.Acquire(context.Background())
	require.NoError(t, err)
	defer conn.Release()
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_lock($1)`, keyID)
	require.NoError(t, err)
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, keyID) //nolint:errcheck
	issuance := make(chan *httptest.ResponseRecorder, 1)
	revocation := make(chan *httptest.ResponseRecorder, 1)
	go func() { issuance <- b.redeem(t, d) }()
	require.Eventually(t, func() bool {
		var n int
		e := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='h_runtime' AND wait_event='advisory'`).Scan(&n)
		return e == nil && n > 0
	}, 3*time.Second, 10*time.Millisecond)
	go func() { revocation <- revoker.source(t, "/revoke", url.Values{"token": {tokens.AccessToken}}) }()
	select {
	case r := <-revocation:
		t.Fatalf("revocation returned before commit serialisation: %d", r.Code)
	case <-time.After(100 * time.Millisecond):
	}
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, keyID)
	require.NoError(t, err)
	out := <-issuance
	require.Equal(t, 200, out.Code)
	f.verified(t, exchangeOutput(t, out).AccessToken, f.other, f.b.ClientID)
	require.Equal(t, 200, (<-revocation).Code)
	assertNoAuthority(t, &b, tokens.AccessToken, g, d)
	var n int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_proofs WHERE binding_id=$1 AND consumed_at IS NOT NULL`, f.binding.ID).Scan(&n))
	require.Equal(t, 1, n)
	// Reverse order: R owns the source lock first, paused in its deferred trigger.
	// I starts before R is acknowledged, but must re-evaluate after COMMIT(R).
	fresh, freshCookies := a.loginConfidential(t)
	freshGrant := a.consent(t, fresh.AccessToken, freshCookies)
	freshProof := a.proof(t, fresh.AccessToken, freshGrant)
	jti, _ := parentJTI(t, f, fresh.AccessToken)
	revName := "h1_revoke_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = f.pool.Exec(context.Background(), fmt.Sprintf(`CREATE FUNCTION identity.%s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.jti='%s' THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON identity.delegation_parent_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.%s()`, revName, jti, keyID, revName, revName))
	require.NoError(t, err)
	defer func() {
		_, e := f.pool.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER %s ON identity.delegation_parent_revocations; DROP FUNCTION identity.%s()`, revName, revName))
		require.NoError(t, e)
	}()
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_lock($1)`, keyID)
	require.NoError(t, err)
	go func() { revocation <- revoker.source(t, "/revoke", url.Values{"token": {fresh.AccessToken}}) }()
	require.Eventually(t, func() bool {
		var n int
		e := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='h_runtime' AND wait_event='advisory'`).Scan(&n)
		return e == nil && n > 0
	}, 3*time.Second, 10*time.Millisecond)
	before := authorityEvents(t, f)
	go func() { issuance <- b.redeem(t, freshProof) }()
	select {
	case r := <-issuance:
		t.Fatalf("issuance bypassed uncommitted R source lock: %d", r.Code)
	case <-time.After(100 * time.Millisecond):
	}
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, keyID)
	require.NoError(t, err)
	require.Equal(t, 200, (<-revocation).Code)
	assertDelegationRejected(t, <-issuance)
	require.Equal(t, before, authorityEvents(t, f))
	assertNoAuthority(t, &b, fresh.AccessToken, freshGrant, freshProof)

	t.Log("I committed before R; R response waits for durable SQL, later D/T_B are denied on other process")
}

func TestDelegationSourceAuthoritySQLPrivilegesAndTenantRevocation(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	g := f.consent(t, parent.AccessToken, cookies)
	d := f.proof(t, parent.AccessToken, g)
	ctx := context.Background()
	for _, stmt := range []string{
		`INSERT INTO identity.delegation_parent_revocations(jti) VALUES('not-a-capability')`,
		`DELETE FROM identity.delegation_parent_revocations`,
		`UPDATE identity.delegation_source_authority SET revision=0`,
		`TRUNCATE identity.delegation_family_revocations`,
		`DELETE FROM identity.delegation_source_tokens`,
	} {
		_, err := f.handler.pool.Exec(ctx, stmt)
		require.Error(t, err, stmt)
	}
	// This is a test-only deliberately unsafe extra grant. The profile detects it
	// rather than assuming membership in the runtime group implies safe rights.
	_, err := f.pool.Exec(ctx, `GRANT UPDATE ON identity.delegation_parent_revocations TO h_runtime`)
	require.NoError(t, err)
	before := authorityEvents(t, f)
	assertNoAuthority(t, f, parent.AccessToken, g, d)
	require.Equal(t, before, authorityEvents(t, f))
	_, err = f.pool.Exec(ctx, `REVOKE UPDATE ON identity.delegation_parent_revocations FROM h_runtime`)
	require.NoError(t, err)
	// A wrong tenant endpoint must not revoke this session/family.
	e := f.server.Config.Handler.(*echo.Echo)
	e.POST("/:org_slug/revoke", f.handler.Revoke)
	wrong := f.call(t, "POST", "/"+f.other.Slug+"/revoke", f.authForm(t, f.other, f.b, url.Values{"token_type_hint": {"refresh_token"}, "token": {parent.RefreshToken}}))
	require.Equal(t, 200, wrong.Code)
	require.Equal(t, 200, f.redeem(t, d).Code)
	// Known dependency failure must not be acknowledged as a successful revoke.
	d = f.proof(t, parent.AccessToken, g)
	previous := f.handler.store
	f.handler.store = session.NewStore(failedRevocationCache{f.handler.rdb}).WithDelegationRevocations(f.handler.pool)
	failed := f.source(t, "/revoke", url.Values{"token": {parent.AccessToken}})
	f.handler.store = previous
	require.Equal(t, 503, failed.Code)
	assertNoAuthority(t, f, parent.AccessToken, g, d)
}

func TestDelegationSourceDisableCommitBeforeConcurrentIssue(t *testing.T) {
	for _, kind := range []string{"user", "client", "tenant", "grant"} {
		t.Run(kind, func(t *testing.T) {
			f := newDelegationFixture(t)
			f.approve(t)
			parent, cookies := f.loginConfidential(t)
			g := f.consent(t, parent.AccessToken, cookies)
			before := authorityEvents(t, f)
			ctx := context.Background()
			tx, err := f.pool.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx) //nolint:errcheck
			switch kind {
			case "user":
				_, err = tx.Exec(ctx, `UPDATE identity.users SET is_active=false WHERE id=$1`, f.user.ID)
			case "client":
				_, err = tx.Exec(ctx, `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, f.client.ClientID)
			case "tenant":
				_, err = tx.Exec(ctx, `UPDATE identity.organizations SET is_active=false WHERE id=$1`, f.org.ID)
			case "grant":
				_, err = tx.Exec(ctx, `UPDATE identity.delegation_grants SET revoked_at=clock_timestamp() WHERE id=$1`, g)
			}
			require.NoError(t, err)
			out := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				out <- f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {g.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}})
			}()
			select {
			case r := <-out:
				t.Fatalf("issuance bypassed pending %s disable: %d", kind, r.Code)
			case <-time.After(100 * time.Millisecond):
			}
			require.NoError(t, tx.Commit(ctx))
			assertDelegationRejected(t, <-out)
			require.Equal(t, before, authorityEvents(t, f))
		})
	}
}

func TestDelegationBulkRevocationWithoutLiveRefreshRows(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	g := f.consent(t, parent.AccessToken, cookies)
	ctx := context.Background()
	rt, err := f.handler.tokens.GetByHash(ctx, oidc.HashToken(parent.RefreshToken))
	require.NoError(t, err)
	require.NoError(t, f.handler.tokens.ConsumeForRotation(ctx, rt.ID))
	// Simulate a failed rotation before successor creation. There is no active
	// refresh row, but a still-live parent and persistent delegation grant exist.
	d := f.proof(t, parent.AccessToken, g)
	require.Equal(t, 200, f.redeem(t, d).Code)
	d = f.proof(t, parent.AccessToken, g)
	require.NoError(t, f.handler.tokens.RevokeAllByUser(ctx, f.org.ID, f.user.ID))
	assertNoAuthority(t, f, parent.AccessToken, g, d)
}

func TestDelegationAccessRevocationIgnoresIncorrectRefreshHint(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	g := f.consent(t, parent.AccessToken, cookies)
	d := f.proof(t, parent.AccessToken, g)
	e := f.server.Config.Handler.(*echo.Echo)
	e.POST("/:org_slug/revoke", f.handler.Revoke)
	r := f.source(t, "/revoke", url.Values{"token": {parent.AccessToken}, "token_type_hint": {"refresh_token"}})
	require.Equal(t, 200, r.Code)
	jti, _ := parentJTI(t, f, parent.AccessToken)
	var n int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_parent_revocations WHERE jti=$1`, jti).Scan(&n))
	require.Equal(t, 1, n)
	assertNoAuthority(t, f, parent.AccessToken, g, d)
}
