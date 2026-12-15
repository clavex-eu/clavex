package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

// Parent and peer have independent application instances, issuer keys loaded
// from the same disposable PEM and distinct DB and Redis connections.
type issuanceCall struct {
	Legacy                         bool
	Code, Access, Approve, Deliver string
	Proofs                         []string
}
type issuanceResult struct {
	HTTPStatus  int
	Responses   []batchCredentialItem `json:"credential_responses"`
	Token       walletTokens
	Transaction string            `json:"transaction_id"`
	Credentials []json.RawMessage `json:"credentials"`
}

func (f vciIssuanceFixture) executeCall(t *testing.T, q issuanceCall) issuanceResult {
	var rec *httptest.ResponseRecorder
	switch {
	case q.Code != "":
		h := &OIDCHandler{vciH: f.h}
		rec = walletHTTP(t, f, h.Token, "token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "pre-authorized_code": {q.Code}}, nil, "", "", nil)
	case q.Legacy:
		var items []any
		for _, proof := range q.Proofs {
			items = append(items, map[string]any{"proofs": map[string]any{"jwt": []string{proof}}})
		}
		rec = f.request(t, f.h.BatchCredential, q.Access, map[string]any{"credential_requests": items})
	case q.Approve != "":
		rec = approveWalletDeferred(t, f, q.Approve)
	case q.Deliver != "":
		rec = f.request(t, f.h.DeferredCredential, q.Access, map[string]string{"transaction_id": q.Deliver})
	default:
		rec = f.request(t, f.h.Credential, q.Access, map[string]any{"proofs": map[string]any{"jwt": q.Proofs}})
	}
	var r issuanceResult
	if rec.Code == 200 || rec.Code == 202 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &r))
		if q.Code != "" {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &r.Token))
		}
	}
	r.HTTPStatus = rec.Code
	return r
}

func TestVCIProcessIntegrity(t *testing.T) {
	ctx := context.Background()
	if slug := os.Getenv("CLAVEX_TEST_ISSUER_PEER"); slug != "" {
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
		require.NoError(t, err)
		cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		require.NoError(t, err)
		defer pool.Close()
		keys, err := oidc.LoadKeySet(os.Getenv("CLAVEX_TEST_ISSUER_KEY"))
		require.NoError(t, err)
		h := NewOID4VCIHandler(pool, keys, StaticBaseURL("https://issuer.example")).WithRedis(vciTestRedis(t))
		org, err := h.orgs.GetBySlug(ctx, slug)
		require.NoError(t, err)
		peer := vciIssuanceFixture{h: h, pool: pool, org: org}
		in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.NewFile(3, "results"))
		require.NoError(t, out.Encode(os.Getpid()))
		for {
			var q issuanceCall
			err = in.Decode(&q)
			if err == io.EOF {
				return
			}
			require.NoError(t, err)
			require.NoError(t, out.Encode(peer.executeCall(t, q)))
		}
	}
	for _, mode := range []string{"immediate", "batch", "legacy", "deferred", "deferred-interruption"} {
		t.Run(mode, func(t *testing.T) {
			f := vciFixture(t)
			observer, err := pgx.ConnectConfig(ctx, f.pool.Config().ConnConfig.Copy())
			require.NoError(t, err)
			defer observer.Close(ctx)
			if strings.HasPrefix(mode, "deferred") {
				_, err := f.pool.Exec(ctx, "UPDATE credential_configs SET deferred_issuance=true WHERE id=$1", f.cfg.ID)
				require.NoError(t, err)
			}
			offer, err := f.h.repo.CreateCredentialOffer(ctx, f.org.ID, nil, f.cfg.VCT, uuid.NewString(), nil, map[string]interface{}{"given_name": "Alice"}, time.Now().Add(time.Hour))
			require.NoError(t, err)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestVCIProcessIntegrity$")
			cmd.Env = append(os.Environ(), "CLAVEX_TEST_ISSUER_PEER="+f.org.Slug, "CLAVEX_TEST_ISSUER_KEY="+f.keyPath)
			rd, wr, err := os.Pipe()
			require.NoError(t, err)
			defer rd.Close()
			cmd.ExtraFiles = []*os.File{wr}
			stdin, err := cmd.StdinPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			wr.Close()
			interrupted := false
			defer func() {
				stdin.Close()
				if !interrupted {
					require.NoError(t, cmd.Wait())
				}
			}()
			send, receive := json.NewEncoder(stdin), json.NewDecoder(rd)
			var pid int
			require.NoError(t, receive.Decode(&pid))
			require.NotEqual(t, os.Getpid(), pid)
			t.Logf("issuer PIDs %d and %d", os.Getpid(), pid)
			compete := func(a, b issuanceCall, success int) issuanceResult {
				require.NoError(t, send.Encode(a))
				local := f.executeCall(t, b)
				var other issuanceResult
				require.NoError(t, receive.Decode(&other))
				t.Logf("HTTP outcomes %d/%d", local.HTTPStatus, other.HTTPStatus)
				if local.HTTPStatus != success {
					local, other = other, local
				}
				require.Equal(t, success, local.HTTPStatus)
				require.GreaterOrEqual(t, other.HTTPStatus, 400)
				require.Less(t, other.HTTPStatus, 500)
				return local
			}
			exchange := issuanceCall{Code: offer.PreAuthCode}
			tok := compete(exchange, exchange, 200).Token
			require.NotEmpty(t, tok.Access)
			require.NoError(t, f.h.repo.BurnUnexchangedOffer(ctx, f.org.ID, offer.ID))
			require.Equal(t, 400, f.executeCall(t, exchange).HTTPStatus)
			var grants, access, refresh int
			require.NoError(t, observer.QueryRow(ctx, `SELECT count(distinct g.id),count(*) filter(where kind='access'),count(*) filter(where kind='refresh') FROM identity.wallet_issuance_grants g JOIN identity.wallet_issuance_tokens t ON t.grant_id=g.id WHERE g.offer_id=$1`, offer.ID).Scan(&grants, &access, &refresh))
			require.Equal(t, 1, grants)
			require.Equal(t, 1, access)
			require.Equal(t, map[bool]int{true: 1}[strings.HasPrefix(mode, "deferred")], refresh)
			t.Logf("committed grants=%d access=%d refresh=%d", grants, access, refresh)
			n := 1
			if mode == "batch" || mode == "legacy" {
				n = 2
			}
			proof := func() issuanceCall {
				nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
				require.NoError(t, err)
				q := issuanceCall{Access: tok.Access, Legacy: mode == "legacy"}
				for range n {
					q.Proofs = append(q.Proofs, vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil))
				}
				return q
			}
			observe := func(want int) {
				var count int
				require.NoError(t, observer.QueryRow(ctx, `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&count))
				require.Equal(t, want, count)
				t.Logf("committed credentials=%d", count)
			}
			if strings.HasPrefix(mode, "deferred") {
				txn := compete(proof(), proof(), 202).Transaction
				require.NotEmpty(t, txn)
				observe(0)
				approve := issuanceCall{Approve: txn}
				if mode == "deferred-interruption" {
					// Hold the final insert behind an independent connection. Interrupt
					// the approval process only after its reservation is durable.
					tx, err := observer.Begin(ctx)
					require.NoError(t, err)
					defer tx.Rollback(ctx)
					_, err = tx.Exec(ctx, "LOCK TABLE identity.issued_credentials IN SHARE MODE")
					require.NoError(t, err)
					require.NoError(t, send.Encode(approve))
					held := func() bool {
						var n int
						err := tx.QueryRow(ctx, `SELECT count(*) FROM identity.issuance_requests q JOIN identity.issuance_terms t USING(org_id,authority_id)
 JOIN identity.deferred_credentials d ON d.id=q.deferred_id WHERE q.org_id=$1 AND d.transaction_id=$2 AND d.status='pending' AND q.state='reserved' AND t.reserved=1 AND t.fulfilled=0`, f.org.ID, txn).Scan(&n)
						return err == nil && n == 1
					}
					require.Eventually(t, held, 5*time.Second, 20*time.Millisecond)
					require.NoError(t, cmd.Process.Kill())
					interrupted = true
					require.Error(t, cmd.Wait())
					require.True(t, held())
					require.NoError(t, tx.Rollback(ctx))
					retry := f.executeCall(t, approve)
					require.GreaterOrEqual(t, retry.HTTPStatus, 400)
					observe(0)
					var holds int
					require.NoError(t, observer.QueryRow(ctx, `SELECT count(*) FROM identity.issuance_requests WHERE org_id=$1 AND resolved_at IS NULL`, f.org.ID).Scan(&holds))
					require.Equal(t, 1, holds)
					t.Logf("peer interrupted after reservation, retry HTTP %d, outstanding %d", retry.HTTPStatus, holds)
					return
				}
				compete(approve, approve, 200)
				observe(1)
				delivery := issuanceCall{Deliver: txn, Access: tok.Access}
				require.Len(t, compete(delivery, delivery, 200).Credentials, 1)
				var delivered bool
				require.NoError(t, observer.QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM identity.deferred_credentials WHERE transaction_id=$1 AND org_id=$2`, txn, f.org.ID).Scan(&delivered))
				require.True(t, delivered)
				t.Log("committed delivery=true")
			} else if mode == "legacy" {
				responses := compete(proof(), proof(), 200).Responses
				require.Len(t, responses, n)
				for _, r := range responses {
					require.Nil(t, r.Error)
					require.NotEmpty(t, r.Credential)
				}
			} else {
				require.Len(t, compete(proof(), proof(), 200).Credentials, n)
			}
			require.Equal(t, 400, f.executeCall(t, proof()).HTTPStatus)
			observe(n)
			var slots, issued int
			require.NoError(t, observer.QueryRow(ctx, `SELECT count(*),count(distinct i.id)
FROM identity.issuance_authorities a JOIN identity.issuance_terms t ON t.authority_id=a.id
JOIN identity.issuance_slots s ON s.term_id=t.term_id AND s.authority_id=a.id
JOIN identity.issuance_requests q ON q.request_id=s.request_id AND q.authority_id=a.id
LEFT JOIN identity.issued_credentials i ON i.id=s.issued_id AND i.org_id=a.org_id
WHERE a.org_id=$1 AND a.offer_id=$2 AND a.exhausted_at IS NOT NULL AND t.fulfilled=t.capacity
AND t.reserved=0 AND q.state='committed' AND (q.deferred_id IS NOT NULL)=$3`, f.org.ID, offer.ID, strings.HasPrefix(mode, "deferred")).Scan(&slots, &issued))
			require.Equal(t, n, slots)
			require.Equal(t, n, issued)
			t.Logf("persisted slots=%d linked credentials=%d", slots, issued)
		})
	}
}

// PostgreSQL now() is frozen at BEGIN. Even a transaction that started before
// expiry must not redeem once the locked offer is past its deadline.
func TestVCIExchangeUsesDatabaseWallClock(t *testing.T) {
	f := vciFixture(t)
	ctx := t.Context()
	offer, err := f.h.repo.CreateCredentialOffer(ctx, f.org.ID, nil, f.cfg.VCT, uuid.NewString(), nil, nil, time.Now().Add(time.Hour))
	require.NoError(t, err)
	repo, tx, err := f.h.repo.BeginIssuance(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	var afterBegin bool
	require.NoError(t, tx.QueryRow(ctx, `UPDATE credential_offers SET expires_at=clock_timestamp() WHERE id=$1 RETURNING expires_at>now()`, offer.ID).Scan(&afterBegin))
	require.True(t, afterBegin)
	_, hash := generateOpaqueToken()
	require.ErrorIs(t, repo.SetOfferAccessToken(ctx, offer.ID, hash), pgx.ErrNoRows)
	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, f.h.repo.BurnUnexchangedOffer(ctx, f.org.ID, offer.ID))
	require.ErrorIs(t, f.h.repo.SetOfferAccessToken(ctx, offer.ID, hash), pgx.ErrNoRows)
}

func TestVCIAdvertisedBatch(t *testing.T) {
	f := vciFixture(t)
	ctx := t.Context()
	req := httptest.NewRequest("GET", "/"+f.org.Slug+"/.well-known/openid-credential-issuer", nil)
	req.Header.Set("Accept", "application/json")
	meta := httptest.NewRecorder()
	c := echo.New().NewContext(req, meta)
	c.SetParamNames("org_slug")
	c.SetParamValues(f.org.Slug)
	require.NoError(t, f.h.IssuerMetadata(c))
	require.Equal(t, 200, meta.Code)
	var advertised oid4w.CredentialIssuerMetadata
	require.NoError(t, json.Unmarshal(meta.Body.Bytes(), &advertised))
	require.NotNil(t, advertised.BatchCredentialIssuance)
	limit := advertised.BatchCredentialIssuance.BatchSize
	require.Equal(t, 3, limit)
	_, access := f.offer(t)
	nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
	require.NoError(t, err)
	var proofs []string
	var keys []jwk.Key
	for range limit + 1 {
		holder := vciTestHolder(t)
		pub, err := jwk.FromRaw(&holder.PublicKey)
		require.NoError(t, err)
		keys = append(keys, pub)
		proofs = append(proofs, vciTestProof(t, holder, "https://issuer.example/"+f.org.Slug, nonce, nil))
		if len(proofs) == 1 {
			second := vciTestProof(t, holder, "https://issuer.example/"+f.org.Slug, nonce, nil)
			require.NotEqual(t, proofs[0], second)
			require.Equal(t, 400, f.executeCall(t, issuanceCall{Access: access, Proofs: []string{proofs[0], second}}).HTTPStatus)
		}
	}
	require.Equal(t, 400, f.executeCall(t, issuanceCall{Access: access, Proofs: proofs}).HTTPStatus)
	count := func(want int) {
		var n int
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM issued_credentials WHERE org_id=$1`, f.org.ID).Scan(&n))
		require.Equal(t, want, n)
	}
	count(0)
	result := f.executeCall(t, issuanceCall{Access: access, Proofs: proofs[:limit]})
	require.Equal(t, 200, result.HTTPStatus)
	require.Len(t, result.Credentials, limit)
	count(limit)
	t.Run("upstream", func(t *testing.T) {
		cp := os.Getenv("CLAVEX_VCI_SUITE_CP")
		if cp == "" {
			t.Skip("requires local OpenID issuer suite classpath CLAVEX_VCI_SUITE_CP")
		}
		data, err := json.Marshal(map[string]any{"credential_issuer_metadata": json.RawMessage(meta.Body.Bytes()), "credentials": result.Credentials, "keys": keys[:limit]})
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), "java", "-cp", cp, "../../scripts/IssuerBatchChecks.java")
		cmd.Stdin = bytes.NewReader(data)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
		out, err := cmd.Output()
		if err != nil {
			if ex, ok := err.(*exec.ExitError); ok {
				t.Logf("suite driver error %s", strings.SplitN(string(ex.Stderr), "\n", 2)[0])
			}
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "VCI") {
				t.Log(line)
			}
		}
		require.Contains(t, string(out), "VCIEnsureBatchBindingKeysMatchSentProofKeys")
	})
}
