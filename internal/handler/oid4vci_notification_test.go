package handler

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwe"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

type notificationCredentialResponse struct {
	NotificationID string `json:"notification_id"`
	Credentials    []struct {
		Credential string `json:"credential"`
	} `json:"credentials"`
}

func issueNotificationCredential(t *testing.T, f vciIssuanceFixture, access string, encrypted bool) notificationCredentialResponse {
	t.Helper()
	nonce, err := f.h.issueCredentialNonce(context.Background(), f.org.Slug)
	require.NoError(t, err)
	body := map[string]any{"credential_configuration_id": oid4w.CredentialConfigID(f.cfg.VCT), "proofs": map[string]any{"jwt": []string{vciTestProof(t, vciTestHolder(t), "https://issuer.example/"+f.org.Slug, nonce, nil)}}}
	var key any
	if encrypted {
		k, pub := responseEncryptionKey(t, "ECDH-ES")
		key = k
		body["credential_response_encryption"] = &credentialResponseEncryptionReq{JWK: pub, Alg: "ECDH-ES", Enc: "A256GCM"}
	}
	rec := walletHTTP(t, f, f.h.Credential, "oid4vci/credential", nil, body, access, "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	data := rec.Body.Bytes()
	if encrypted {
		require.Equal(t, "application/jwt", rec.Header().Get("Content-Type"))
		data, err = jwe.Decrypt(data, jwe.WithKey(jwa.ECDH_ES, key))
		require.NoError(t, err)
	}
	var response notificationCredentialResponse
	require.NoError(t, json.Unmarshal(data, &response))
	require.NotEmpty(t, response.NotificationID)
	require.Len(t, response.Credentials, 1)
	return response
}

func notificationBody(id, event string) map[string]any {
	return map[string]any{"notification_id": id, "event": event}
}

func TestVCINotificationRejectsUnauthorisedTokensAndIdentifiers(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	offer, access := f.offer(t)
	issued := issueNotificationCredential(t, f, access, false)
	for _, token := range []string{"", "arbitrary-not-a-token", "eyJhbGciOiJub25lIn0.e30.", "Bearer " + access} {
		rec := f.request(t, f.h.Notification, token, notificationBody(issued.NotificationID, "credential_accepted"))
		require.Equal(t, 401, rec.Code, rec.Body.String())
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	}
	_, unrelated := f.offer(t)
	rec := f.request(t, f.h.Notification, unrelated, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 400, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "invalid_notification_id")
	rec = f.request(t, f.h.Notification, access, notificationBody(uuid.NewString(), "credential_failure"))
	require.Equal(t, 400, rec.Code, rec.Body.String())
	other := vciFixture(t)
	rec = other.request(t, other.h.Notification, access, notificationBody(issued.NotificationID, "credential_accepted"))
	require.Equal(t, 401, rec.Code, rec.Body.String())
	_, err := f.pool.Exec(ctx, `UPDATE identity.credential_offers SET access_token_expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1`, offer.ID)
	require.NoError(t, err)
	rec = f.request(t, f.h.Notification, access, notificationBody(issued.NotificationID, "credential_accepted"))
	require.Equal(t, 401, rec.Code, rec.Body.String())
	var count int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.oid4vci_credential_notifications WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Zero(t, count)
}

func TestVCINotificationIsIdempotentFeedbackAndNeverRevokes(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	_, access := f.offer(t)
	issued := issueNotificationCredential(t, f, access, false)
	_, otherAccess := f.offer(t)
	other := issueNotificationCredential(t, f, otherAccess, false)
	// Even a valid notification cannot select another credential via an extension.
	body := notificationBody(issued.NotificationID, "credential_deleted")
	body["credential_id"] = oid4w.HashToken(other.Credentials[0].Credential)
	body["unknown_extension"] = map[string]any{"untrusted": "ignored"}
	rec := f.request(t, f.h.Notification, access, body)
	require.Equal(t, 204, rec.Code, rec.Body.String())
	require.Empty(t, rec.Body.String())
	var wg sync.WaitGroup
	codes := make(chan int, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- f.request(t, f.h.Notification, access, notificationBody(issued.NotificationID, "credential_deleted")).Code
		}()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		require.Equal(t, 204, code)
	}
	for _, event := range []string{"credential_accepted", "credential_failure"} {
		rec = f.request(t, f.h.Notification, access, notificationBody(issued.NotificationID, event))
		require.Equal(t, 204, rec.Code, rec.Body.String())
	}
	var count int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.oid4vci_credential_notifications WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Equal(t, 3, count)
	own, err := f.h.repo.GetIssuedCredentialByHash(ctx, f.org.ID, oid4w.HashToken(issued.Credentials[0].Credential))
	require.NoError(t, err)
	var linked uuid.UUID
	var raw []byte
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT issued_credential_id,raw_payload FROM identity.oid4vci_credential_notifications WHERE org_id=$1 AND event='credential_deleted'`, f.org.ID).Scan(&linked, &raw))
	require.Equal(t, own.ID, linked)
	require.NotContains(t, string(raw), "credential_id")
	require.NotContains(t, string(raw), "unknown_extension")
	for _, credential := range []string{issued.Credentials[0].Credential, other.Credentials[0].Credential} {
		row, err := f.h.repo.GetIssuedCredentialByHash(ctx, f.org.ID, oid4w.HashToken(credential))
		require.NoError(t, err)
		require.False(t, row.IsRevoked)
	}
}

func TestVCINotificationJWTValidationAndRevocation(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	user, err := f.h.users.Create(ctx, f.org.ID, "notification@example.test", nil, nil)
	require.NoError(t, err)
	tc := &oidc.TokenConfig{Keys: f.h.keys, Issuer: "https://issuer.example/" + f.org.Slug, AccessTokenTTL: 5 * time.Minute}
	claims := &oidc.UserClaims{UserID: user.ID.String(), OrgID: f.org.ID.String()}
	access, jti, err := tc.IssueAccessToken("wallet", oid4w.CredentialConfigID(f.cfg.VCT), claims, nil, nil)
	require.NoError(t, err)
	issued := issueNotificationCredential(t, f, access, true)
	rec := f.request(t, f.h.Notification, access, notificationBody(issued.NotificationID, "credential_accepted"))
	require.Equal(t, 204, rec.Code, rec.Body.String())
	other, _, err := tc.IssueAccessToken("wallet", oid4w.CredentialConfigID(f.cfg.VCT), claims, nil, nil)
	require.NoError(t, err)
	rec = f.request(t, f.h.Notification, other, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 400, rec.Code, rec.Body.String())
	wrong := *tc
	wrong.Issuer = "https://untrusted.example"
	wrongAccess, _, err := wrong.IssueAccessToken("wallet", "identity", claims, nil, nil)
	require.NoError(t, err)
	rec = f.request(t, f.h.Notification, wrongAccess, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 401, rec.Code)
	expired := *tc
	expired.AccessTokenTTL = -time.Minute
	expiredAccess, _, err := expired.IssueAccessToken("wallet", "identity", claims, nil, nil)
	require.NoError(t, err)
	rec = f.request(t, f.h.Notification, expiredAccess, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 401, rec.Code)
	require.NoError(t, session.NewStore(f.h.rdb).RevokeToken(ctx, jti, time.Minute))
	rec = f.request(t, f.h.Notification, access, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 401, rec.Code)
	var count int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.oid4vci_credential_notifications WHERE org_id=$1`, f.org.ID).Scan(&count))
	require.Equal(t, 1, count)
}

func TestVCINotificationDeferredGrantAndRevokedJWTGrant(t *testing.T) {
	for _, authCode := range []bool{false, true} {
		t.Run(map[bool]string{false: "opaque", true: "authorization_code"}[authCode], func(t *testing.T) {
			f := vciFixture(t)
			ctx := context.Background()
			var tokens walletTokens
			if authCode {
				h, id, secret := confidentialWallet(t, f)
				_, err := f.pool.Exec(ctx, `UPDATE identity.credential_configs SET deferred_issuance=true WHERE id=$1`, f.cfg.ID)
				require.NoError(t, err)
				raw, verifier := createWalletCode(t, f, id, oid4w.CredentialConfigID(f.cfg.VCT))
				tokens = decodeWalletTokens(t, walletHTTP(t, f, basicWallet(h.Token, id, secret), "token", url.Values{"grant_type": {"authorization_code"}, "code": {raw}, "redirect_uri": {"https://wallet.example/callback"}, "code_verifier": {verifier}}, nil, "", "", nil))
			} else {
				tokens = startWallet(t, f, deferredOffer(t, f, nil))
			}
			transaction, _ := requestDeferred(t, f, tokens)
			renewed := tokens
			if !authCode {
				renewed = decodeWalletTokens(t, refreshWallet(t, f, tokens.Refresh))
			}
			require.Equal(t, 200, approveWalletDeferred(t, f, transaction).Code)
			rec := walletHTTP(t, f, f.h.DeferredCredential, "oid4vci/deferred-credential", nil, map[string]string{"transaction_id": transaction}, renewed.Access, "", nil)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			var response notificationCredentialResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
			require.NotEmpty(t, response.NotificationID)
			rec = f.request(t, f.h.Notification, tokens.Access, notificationBody(response.NotificationID, "credential_accepted"))
			require.Equal(t, 204, rec.Code, rec.Body.String())
			grant, _, _, err := f.h.repo.WalletGrantForToken(ctx, hashToken(tokens.Access), "access")
			require.NoError(t, err)
			require.NotNil(t, grant.ClosedAt)
			rec = f.request(t, f.h.Notification, renewed.Access, notificationBody(response.NotificationID, "credential_accepted"))
			require.Equal(t, 204, rec.Code, rec.Body.String())
			require.NoError(t, f.h.repo.RevokeWalletGrant(ctx, grant.ID))
			rec = f.request(t, f.h.Notification, tokens.Access, notificationBody(response.NotificationID, "credential_failure"))
			require.Equal(t, 401, rec.Code, rec.Body.String())
		})
	}
}

func TestVCINotificationRejectsMalformedRequests(t *testing.T) {
	f := vciFixture(t)
	_, access := f.offer(t)
	issued := issueNotificationCredential(t, f, access, false)
	bodies := []string{`[]`, `{"notification_id":"x","event":"credential_accepted","event":"credential_failure"}`, `{"notification_id":null,"event":"credential_accepted"}`, `{"notification_id":"x","event":"credential_accepted"} {}`, `{"notification_id":"x","event":42}`, strings.Repeat(" ", 64<<10) + `{}`, `{"notification_id":"x","event":"invalid"}`}
	for _, body := range bodies {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", echo.MIMEApplicationJSON)
		req.Header.Set("Authorization", "Bearer "+access)
		e := echo.New()
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetParamNames("org_slug")
		c.SetParamValues(f.org.Slug)
		if err := f.h.Notification(c); err != nil {
			e.HTTPErrorHandler(err, c)
		}
		require.Equal(t, 400, rec.Code, rec.Body.String())
	}
	for _, desc := range []string{"bad\nline", `bad\slash`, `bad"quote`, "città"} {
		body := notificationBody(issued.NotificationID, "credential_failure")
		body["event_description"] = desc
		rec := f.request(t, f.h.Notification, access, body)
		require.Equal(t, 400, rec.Code, rec.Body.String())
	}
}

func TestDecodeNotificationIgnoresUnknownParameters(t *testing.T) {
	req, err := decodeNotification([]byte(`{"notification_id":"known","event":"credential_accepted","credential_id":{"arbitrary":"ignored"}}`))
	require.NoError(t, err)
	require.Nil(t, req.CredentialID)
}

func TestVCINotificationSenderBinding(t *testing.T) {
	for _, mode := range []string{"dpop", "mtls"} {
		t.Run(mode, func(t *testing.T) {
			f := vciFixture(t)
			key := vciTestHolder(t)
			cert := &x509.Certificate{Raw: []byte("notification TLS test certificate")}
			connection := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			endpoint := "https://issuer.example/" + f.org.Slug
			// A tracked grant retains binding after delivery has closed issuance.
			offer := deferredOffer(t, f, nil)
			form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:pre-authorized_code"}, "pre-authorized_code": {offer.PreAuthCode}}
			proof := ""
			if mode == "dpop" {
				proof = walletDPoP(t, key, endpoint+"/oid4vci/token", "", false)
				connection = nil
			}
			tokens := decodeWalletTokens(t, walletHTTP(t, f, f.h.Token, "oid4vci/token", form, nil, "", proof, connection))
			proof = ""
			if mode == "dpop" {
				proof = walletDPoP(t, key, endpoint+"/oid4vci/credential", tokens.Access, false)
			}
			credentialProof := vciTestProof(t, vciTestHolder(t), endpoint, tokens.Nonce, nil)
			rec := walletHTTP(t, f, f.h.Credential, "oid4vci/credential", nil, map[string]any{"proofs": map[string]any{"jwt": []string{credentialProof}}}, tokens.Access, proof, connection)
			require.Equal(t, 202, rec.Code, rec.Body.String())
			var pending struct {
				Transaction string `json:"transaction_id"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pending))
			require.Equal(t, 200, approveWalletDeferred(t, f, pending.Transaction).Code)
			proof = ""
			if mode == "dpop" {
				proof = walletDPoP(t, key, endpoint+"/oid4vci/deferred-credential", tokens.Access, false)
			}
			rec = walletHTTP(t, f, f.h.DeferredCredential, "oid4vci/deferred-credential", nil, map[string]string{"transaction_id": pending.Transaction}, tokens.Access, proof, connection)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			var response notificationCredentialResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
			require.NotEmpty(t, response.NotificationID)
			body := notificationBody(response.NotificationID, "credential_accepted")
			rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, "", nil)
			require.Equal(t, 401, rec.Code, rec.Body.String())
			if mode == "dpop" {
				target := endpoint + "/oid4vci/notification"
				for _, bad := range []string{walletDPoP(t, vciTestHolder(t), target, tokens.Access, false), walletDPoP(t, key, target, tokens.Access, true), walletDPoP(t, key, target, "another-token", false), walletDPoP(t, key, endpoint+"/oid4vci/credential", tokens.Access, false)} {
					rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, bad, nil)
					require.Equal(t, 401, rec.Code, rec.Body.String())
				}
				proof = walletDPoP(t, key, target, tokens.Access, false)
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, proof, nil)
				require.Equal(t, 204, rec.Code, rec.Body.String())
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, proof, nil)
				require.Equal(t, 401, rec.Code, rec.Body.String())
				// Repeat feedback succeeds with a fresh proof, not a replayed proof.
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, walletDPoP(t, key, target, tokens.Access, false), nil)
				require.Equal(t, 204, rec.Code, rec.Body.String())
			} else {
				other := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("different certificate")}}}
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, "", other)
				require.Equal(t, 401, rec.Code, rec.Body.String())
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, body, tokens.Access, "", connection)
				require.Equal(t, 204, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestVCINotificationStorageFailureDoesNotAcknowledge(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	_, access := f.offer(t)
	issued := issueNotificationCredential(t, f, access, false)
	// Transaction-local relation rename: no changes escape this rollback.
	scoped, tx, err := f.h.beginCredentialIssuance(ctx, nil, "")
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `ALTER TABLE identity.oid4vci_credential_notifications RENAME TO notification_test_unavailable`)
	require.NoError(t, err)
	rec := f.request(t, scoped.Notification, access, notificationBody(issued.NotificationID, "credential_failure"))
	require.Equal(t, 503, rec.Code, rec.Body.String())
}

func TestVCINotificationUntrackedJWTRequiresSenderAndRevocationStore(t *testing.T) {
	for _, mode := range []string{"dpop", "mtls"} {
		t.Run(mode, func(t *testing.T) {
			f := vciFixture(t)
			ctx := context.Background()
			endpoint := "https://issuer.example/" + f.org.Slug
			user, err := f.h.users.Create(ctx, f.org.ID, "bound-notification@example.test", nil, nil)
			require.NoError(t, err)
			key := vciTestHolder(t)
			cert := &x509.Certificate{Raw: []byte("legacy JWT notification client")}
			conn := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			var dpop *oidc.DPoPKey
			var mtls *oidc.MTLSCert
			if mode == "dpop" {
				public, err := jwk.FromRaw(&key.PublicKey)
				require.NoError(t, err)
				thumbprint, err := public.Thumbprint(crypto.SHA256)
				require.NoError(t, err)
				dpop = &oidc.DPoPKey{JKT: base64.RawURLEncoding.EncodeToString(thumbprint)}
				conn = nil
			} else {
				mtls = &oidc.MTLSCert{X5TS256: oidc.CertThumbprint(cert)}
			}
			tc := &oidc.TokenConfig{Keys: f.h.keys, Issuer: endpoint, AccessTokenTTL: 5 * time.Minute}
			access, _, err := tc.IssueAccessToken("wallet", oid4w.CredentialConfigID(f.cfg.VCT), &oidc.UserClaims{UserID: user.ID.String(), OrgID: f.org.ID.String()}, dpop, mtls)
			require.NoError(t, err)
			nonce, err := f.h.issueCredentialNonce(ctx, f.org.Slug)
			require.NoError(t, err)
			body := map[string]any{"credential_configuration_id": oid4w.CredentialConfigID(f.cfg.VCT), "proofs": map[string]any{"jwt": []string{vciTestProof(t, vciTestHolder(t), endpoint, nonce, nil)}}}
			proof := ""
			if mode == "dpop" {
				proof = walletDPoP(t, key, endpoint+"/oid4vci/credential", access, false)
			}
			rec := walletHTTP(t, f, f.h.Credential, "oid4vci/credential", nil, body, access, proof, conn)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			var issued notificationCredentialResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued))
			require.NotEmpty(t, issued.NotificationID)
			feedback := notificationBody(issued.NotificationID, "credential_accepted")
			rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, feedback, access, "", nil)
			require.Equal(t, 401, rec.Code, rec.Body.String())
			proof = ""
			if mode == "dpop" {
				proof = walletDPoP(t, key, endpoint+"/oid4vci/notification", access, false)
			}
			unavailable := *f.h
			unavailable.rdb = nil
			rec = walletHTTP(t, f, unavailable.Notification, "oid4vci/notification", nil, feedback, access, proof, conn)
			require.Equal(t, 503, rec.Code, rec.Body.String())
			rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, feedback, access, proof, conn)
			require.Equal(t, 204, rec.Code, rec.Body.String())
			if mode == "dpop" {
				rec = walletHTTP(t, f, f.h.Notification, "oid4vci/notification", nil, feedback, access, proof, conn)
				require.Equal(t, 401, rec.Code, rec.Body.String())
			}
			var count int
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.oid4vci_credential_notifications WHERE org_id=$1`, f.org.ID).Scan(&count))
			require.Equal(t, 1, count)
		})
	}
}
