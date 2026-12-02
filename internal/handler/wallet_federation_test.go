package handler

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/repository"
	gjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestWalletFederationDraft06Mounted(t *testing.T) {
	if !strings.Contains(os.Getenv("TEST_DATABASE_URL"), "/clavex_fed06_owned?") {
		t.Skip("owned Wallet Federation fixture database required")
	}
	f := vciFixture(t)
	oidcHandler, client, _ := confidentialWallet(t, f)
	cfg := oidcHandler.cfg
	cfg.Federation.Enabled = true
	kek := sha256.Sum256([]byte(uuid.NewString()))
	cfg.Auth.KeyEncryptionKey = base64.RawURLEncoding.EncodeToString(kek[:])
	ctx := t.Context()
	_, err := f.pool.Exec(ctx, "UPDATE identity.oidc_clients SET token_endpoint_auth_method='attest_jwt_client_auth' WHERE client_id=$1", client)
	require.NoError(t, err)
	entity := walletTenantIssuer(f.h.cfg.BaseURL(), f.org.Slug)
	endpoint := entity + "/oid4vci/token"
	vp := NewOID4VPHandler(f.pool, f.h.keys, f.h.cfg, nil, true, nil, "", "")
	fed := federation.NewHandler(cfg, f.pool, f.h.keys)
	AttachWalletFederation(cfg, f.pool, f.h, vp, fed)

	enc, err := federation.CredentialEncryptor(cfg.Auth.KeyEncryptionKey)
	require.NoError(t, err)
	managed, err := federation.GenerateCredential(enc, &f.org.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	require.NoError(t, repository.NewSigningKeyRepository(f.pool).InsertFederationCredential(ctx, managed))
	cert, err := x509.ParseCertificate(managed.Certificate)
	require.NoError(t, err)

	harness := echo.New()
	harness.GET("/:org_slug/.well-known/openid-federation", fed.EntityConfiguration)
	harness.POST("/:org_slug/wallet/request", vp.CreateRequest)
	harness.GET("/:org_slug/wallet/request/:req_id", vp.GetRequest)
	harness.GET("/:org_slug/wallet/request/:req_id/status", vp.RequestStatus)
	harness.POST("/:org_slug/wallet/response", vp.Response)

	mux := http.NewServeMux()
	peer := httptest.NewTLSServer(mux)
	defer peer.Close()
	anchor, provider, external := peer.URL+"/anchor", peer.URL+"/wallet-provider", peer.URL+"/issuer"
	kind := peer.URL + "/mark/approved-wallet"
	anchorKey, entityKey, protocolKey, holder := vciTestHolder(t), vciTestHolder(t), vciTestHolder(t), vciTestHolder(t)
	makeKeySet := func(key crypto.PublicKey, kid string) json.RawMessage {
		raw, err := walletPublicJWKS(key, kid)
		require.NoError(t, err)
		return raw
	}
	sign := func(key crypto.Signer, kid, typ string, claims gjwt.MapClaims) string {
		tok := gjwt.NewWithClaims(gjwt.SigningMethodES256, claims)
		tok.Header["kid"], tok.Header["typ"] = kid, typ
		signed, err := tok.SignedString(key)
		if err != nil {
			panic(err)
		}
		return signed
	}
	now := time.Now().Unix()
	statement := func(signing crypto.Signer, kid, issuer, sub string, keys json.RawMessage, extra gjwt.MapClaims) string {
		claims := gjwt.MapClaims{"iss": issuer, "sub": sub, "iat": now, "exp": now + 300, "jwks": keys}
		for k, v := range extra {
			claims[k] = v
		}
		return sign(signing, kid, "entity-statement+jwt", claims)
	}
	aKeys := makeKeySet(&anchorKey.PublicKey, "root")
	pKeys := makeKeySet(&entityKey.PublicKey, "wallet-entity")
	protocol := makeKeySet(&protocolKey.PublicKey, "wallet-protocol")
	localKeys := makeKeySet(cert.PublicKey, "federation:"+managed.ID.String())
	mark := sign(anchorKey, "root", "trust-mark+jwt", gjwt.MapClaims{"iss": anchor, "sub": provider, "trust_mark_type": kind, "iat": now, "exp": now + 180})
	rootEC := statement(anchorKey, "root", anchor, anchor, aKeys, gjwt.MapClaims{
		"trust_mark_issuers": map[string][]string{kind: {anchor}},
		"metadata": map[string]any{"federation_entity": map[string]any{
			"federation_fetch_endpoint":             peer.URL + "/fetch",
			"federation_trust_mark_status_endpoint": peer.URL + "/status",
		}},
	})
	var omitted, revoked atomic.Bool
	mux.HandleFunc("/anchor/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(rootEC)) })
	mux.HandleFunc("/wallet-provider/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) {
		extra := gjwt.MapClaims{"authority_hints": []string{anchor}, "metadata": map[string]any{
			federation.WalletProviderRole: map[string]any{"jwks": protocol},
		}}
		if !omitted.Load() {
			extra["trust_marks"] = []map[string]string{{"trust_mark_type": kind, "trust_mark": mark}}
		}
		_, _ = w.Write([]byte(statement(entityKey, "wallet-entity", provider, provider, pKeys, extra)))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || r.Form.Get("trust_mark") != mark {
			w.WriteHeader(400)
			return
		}
		value := "active"
		if revoked.Load() {
			value = "revoked"
		}
		w.Header().Set("Content-Type", "application/trust-mark-status-response+jwt")
		_, _ = w.Write([]byte(sign(anchorKey, "root", "trust-mark-status-response+jwt", gjwt.MapClaims{
			"iss": anchor, "iat": time.Now().Unix(), "trust_mark": mark, "status": value,
		})))
	})
	externalProtocol := vciTestHolder(t)
	externalFederation := vciTestHolder(t)
	externalKeys := makeKeySet(&externalFederation.PublicKey, "external-federation")
	mux.HandleFunc("/issuer/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(statement(externalFederation, "external-federation", external, external, externalKeys, gjwt.MapClaims{
			"authority_hints": []string{anchor},
			"metadata": map[string]any{federation.WalletIssuerRole: map[string]any{
				"credential_issuer": external, "credential_endpoint": external + "/credential", "jwks": makeKeySet(&externalProtocol.PublicKey, "external-protocol"),
				"credential_configurations_supported": map[string]any{"identity": map[string]string{"format": "dc+sd-jwt", "vct": f.cfg.VCT}},
			}},
		})))
	})
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("sub") {
		case external:
			_, _ = w.Write([]byte(statement(anchorKey, "root", anchor, external, externalKeys, nil)))
		case entity:
			_, _ = w.Write([]byte(statement(anchorKey, "root", anchor, entity, localKeys, nil)))
		case provider:
			_, _ = w.Write([]byte(statement(anchorKey, "root", anchor, provider, pKeys, nil)))
		default:
			w.WriteHeader(404)
		}
	})
	clientHTTP := *peer.Client()
	realTransport := clientHTTP.Transport
	clientHTTP.Transport = walletStatusTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == entity+"/.well-known/openid-federation" {
			rec := httptest.NewRecorder()
			harness.ServeHTTP(rec, r)
			return rec.Result(), nil
		}
		return realTransport.RoundTrip(r)
	})
	federation.SetDefaultHTTPClient(&clientHTTP)
	defer federation.SetDefaultHTTPClient(nil)

	repo := repository.NewFederationRepository(f.pool)
	platform, err := repo.ReadOpenIDAuthority(ctx, uuid.Nil)
	require.NoError(t, err)
	update := func(org uuid.UUID, expected repository.OpenIDFederationAuthority, settings federation.AuthoritySettings) repository.OpenIDFederationAuthority {
		raw, err := json.Marshal(settings)
		require.NoError(t, err)
		out, err := repo.UpdateOpenIDAuthority(ctx, org, expected, raw, "synthetic-fed06")
		require.NoError(t, err)
		return out
	}
	baseAuthority := federation.AuthoritySettings{Enabled: true, Anchors: []federation.AnchorConfig{{EntityID: anchor, Mode: "https_bootstrap"}}}
	update(uuid.Nil, platform, baseAuthority)
	query := map[string]any{"credentials": []any{map[string]any{"id": "identity", "format": "dc+sd-jwt",
		"meta": map[string]any{"vct_values": []string{f.cfg.VCT}}, "claims": []any{map[string]any{"path": []string{"given_name"}}}}}}
	rawQuery, err := json.Marshal(query)
	require.NoError(t, err)
	current, err := repo.ReadOpenIDAuthority(ctx, f.org.ID)
	require.NoError(t, err)
	settings := federation.AuthoritySettings{Enabled: true, AuthorityHints: []string{anchor}, SharedAnchors: []string{anchor}, SigningCredentialID: &managed.ID,
		Wallet: &federation.WalletSettings{Version: federation.WalletDraft06, Anchor: anchor, WalletProviders: []string{provider},
			CredentialIssuers: []string{entity, external}, IssuanceTypes: []string{f.cfg.VCT}, VerifierQueries: []json.RawMessage{rawQuery},
			RequiredMarks: map[string][]string{federation.WalletProviderRole: {kind}}}}
	current = update(f.org.ID, current, settings)

	call := func(method, path string, data any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(data)
		require.NoError(t, err)
		req := httptest.NewRequest(method, f.h.cfg.BaseURL()+path, strings.NewReader(string(raw)))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		harness.ServeHTTP(rec, req)
		return rec
	}
	base := "/" + f.org.Slug
	ec := call("GET", base+"/.well-known/openid-federation", nil)
	require.Equal(t, 200, ec.Code, ec.Body.String())
	doc, err := gjwt.Parse(ec.Body.String(), func(*gjwt.Token) (any, error) { return cert.PublicKey, nil })
	require.NoError(t, err)
	roles := doc.Claims.(gjwt.MapClaims)["metadata"].(map[string]any)
	for _, role := range []string{federation.WalletIssuerRole, federation.WalletVerifierRole, federation.WalletAuthorizationRole} {
		require.Contains(t, roles, role)
	}
	require.NotContains(t, roles, federation.WalletProviderRole)

	preauth := "urn:ietf:params:oauth:grant-type:pre-authorized_code"
	newOffer := func() string {
		code := uuid.NewString()
		_, err := f.h.repo.CreateCredentialOffer(ctx, f.org.ID, nil, f.cfg.VCT, code, nil, map[string]any{"given_name": "Alice"}, time.Now().Add(time.Hour))
		require.NoError(t, err)
		return code
	}
	pub, err := jwk.FromRaw(&holder.PublicKey)
	require.NoError(t, err)
	sendToken := func(form url.Values, signing crypto.Signer, walletEntity string, sender bool) *httptest.ResponseRecorder {
		now := time.Now().Unix()
		attest := sign(signing, "wallet-protocol", "oauth-client-attestation+jwt", gjwt.MapClaims{
			"iss": walletEntity, "sub": client, "iat": now, "exp": now + 120, "cnf": map[string]any{"jwk": pub},
		})
		pop := sign(holder, "holder", "oauth-client-attestation-pop+jwt", gjwt.MapClaims{
			"iss": client, "aud": endpoint, "iat": now, "jti": uuid.NewString(),
		})
		h := func(c echo.Context) error {
			c.Request().Header.Set("OAuth-Client-Attestation", attest)
			c.Request().Header.Set("OAuth-Client-Attestation-PoP", pop)
			return f.h.Token(c)
		}
		proof := ""
		if sender {
			proof = walletDPoP(t, holder, endpoint, "", false)
		}
		return walletHTTP(t, f, h, "oid4vci/token", form, nil, "", proof, nil)
	}
	tokenRequest := func(code string, signer crypto.Signer, entity string, sender bool) *httptest.ResponseRecorder {
		return sendToken(url.Values{"grant_type": {preauth}, "pre-authorized_code": {code}, "client_id": {client}}, signer, entity, sender)
	}
	code := newOffer()
	require.Equal(t, 401, tokenRequest(code, protocolKey, peer.URL+"/foreign", true).Code)
	require.Equal(t, 401, tokenRequest(code, entityKey, provider, true).Code)
	omitted.Store(true)
	require.Equal(t, 401, tokenRequest(code, protocolKey, provider, true).Code)
	omitted.Store(false)
	revoked.Store(true)
	require.Equal(t, 401, tokenRequest(code, protocolKey, provider, true).Code)
	revoked.Store(false)
	require.Equal(t, 400, tokenRequest(code, protocolKey, provider, false).Code)
	federatedTokens := func(rec *httptest.ResponseRecorder) walletTokens {
		require.Equal(t, 200, rec.Code, rec.Body.String())
		var out walletTokens
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.NotEmpty(t, out.Access)
		require.NotEmpty(t, out.Nonce)
		return out
	}
	tokens := federatedTokens(tokenRequest(code, protocolKey, provider, true))
	require.Empty(t, tokens.Refresh)
	grant, _, _, err := f.h.repo.WalletGrantForToken(ctx, hashToken(tokens.Access), "access")
	require.NoError(t, err)
	require.NotNil(t, grant.WalletFederation)
	require.Equal(t, current.Version(), grant.WalletFederation.Revision)
	require.LessOrEqual(t, tokens.Expires, 60)
	issue := func(tokens walletTokens) *httptest.ResponseRecorder {
		holderProof := vciTestProof(t, holder, entity, tokens.Nonce, nil)
		credentialEndpoint := entity + "/oid4vci/credential"
		return walletHTTP(t, f, f.h.Credential, "oid4vci/credential", nil, map[string]any{"proofs": map[string]any{"jwt": []string{holderProof}}},
			tokens.Access, walletDPoP(t, holder, credentialEndpoint, tokens.Access, false), nil)
	}
	issued := issue(tokens)
	require.Equal(t, 200, issued.Code, issued.Body.String())
	var creds struct {
		Credentials []struct {
			Credential string `json:"credential"`
		} `json:"credentials"`
	}
	require.NoError(t, json.Unmarshal(issued.Body.Bytes(), &creds))
	require.Len(t, creds.Credentials, 1)

	create := call("POST", base+"/wallet/request", map[string]any{"dcql_query": query})
	require.Equal(t, 201, create.Code, create.Body.String())
	var req struct {
		ID string `json:"request_id"`
	}
	require.NoError(t, json.Unmarshal(create.Body.Bytes(), &req))
	jar := call("GET", base+"/wallet/request/"+req.ID, nil)
	require.Equal(t, 200, jar.Code, jar.Body.String())
	key, _, err := vp.walletVerifierKey()
	require.NoError(t, err)
	request, err := gjwt.Parse(jar.Body.String(), func(*gjwt.Token) (any, error) { return key.Public(), nil })
	require.NoError(t, err)
	require.NotEmpty(t, request.Header["trust_chain"])
	claims := request.Claims.(gjwt.MapClaims)
	audience := federationVPClientPrefix + entity
	require.Equal(t, audience, claims["client_id"])
	credential := strings.TrimSuffix(creds.Credentials[0].Credential, "~") + "~"
	digest := sha256.Sum256([]byte(credential))
	kb := sign(holder, "holder", "kb+jwt", gjwt.MapClaims{
		"aud": audience, "nonce": claims["nonce"], "iat": time.Now().Unix(), "sd_hash": base64.RawURLEncoding.EncodeToString(digest[:]),
	})
	envelope, err := json.Marshal(map[string][]string{"identity": {credential + kb}})
	require.NoError(t, err)
	submission := map[string]any{"state": req.ID, "vp_token": string(envelope)}
	response := call("POST", base+"/wallet/response", submission)
	require.Equal(t, 200, response.Code, response.Body.String())
	require.Equal(t, 400, call("POST", base+"/wallet/response", submission).Code)
	require.Equal(t, 403, call("POST", base+"/wallet/request", map[string]any{"dcql_query": map[string]any{
		"credentials": []any{map[string]any{"id": "different", "format": "dc+sd-jwt", "meta": map[string]any{"vct_values": []string{f.cfg.VCT}}}},
	}}).Code)

	independentCredential := func(signer crypto.Signer, iss, vct string) string {
		return sign(signer, "external-protocol", "dc+sd-jwt", gjwt.MapClaims{
			"iss": iss, "sub": "external-identity", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"vct": vct, "given_name": "Alice", "_sd_alg": "sha-256", "cnf": map[string]any{"jwk": pub},
		}) + "~"
	}
	submitIndependent := func(wire string, want int) {
		created := call("POST", base+"/wallet/request", map[string]any{"dcql_query": query})
		require.Equal(t, 201, created.Code, created.Body.String())
		var challenge struct {
			ID    string `json:"request_id"`
			Nonce string `json:"nonce"`
		}
		require.NoError(t, json.Unmarshal(created.Body.Bytes(), &challenge))
		digest := sha256.Sum256([]byte(wire))
		kb := sign(holder, "holder", "kb+jwt", gjwt.MapClaims{"aud": audience, "nonce": challenge.Nonce, "iat": time.Now().Unix(),
			"sd_hash": base64.RawURLEncoding.EncodeToString(digest[:])})
		token, err := json.Marshal(map[string][]string{"identity": {wire + kb}})
		require.NoError(t, err)
		reply := call("POST", base+"/wallet/response", map[string]any{"state": challenge.ID, "vp_token": string(token)})
		require.Equal(t, want, reply.Code, reply.Body.String())
	}
	submitIndependent(independentCredential(externalProtocol, external, f.cfg.VCT), 200)
	submitIndependent(independentCredential(externalFederation, external, f.cfg.VCT), 400)
	submitIndependent(independentCredential(externalProtocol, external+"/foreign", f.cfg.VCT), 400)
	submitIndependent(independentCredential(externalProtocol, external, f.cfg.VCT+"/unentitled"), 400)
	foreign, err := f.h.orgs.Create(ctx, "foreign fixture", "foreign-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(context.Background(), "DELETE FROM identity.organizations WHERE id=$1", foreign.ID)
		if err != nil && t.Context().Err() == nil {
			t.Error(err)
		}
	})
	require.Equal(t, 404, call("GET", "/"+foreign.Slug+"/wallet/request/"+req.ID+"/status", nil).Code)

	loginCode, verifier := createWalletCode(t, f, client, oid4w.CredentialConfigID(f.cfg.VCT))
	requestForm := url.Values{"grant_type": {"authorization_code"}, "code": {loginCode}, "client_id": {client},
		"redirect_uri": {"https://wallet.example/callback"}, "code_verifier": {"wrong"}}
	require.Equal(t, 400, sendToken(requestForm, protocolKey, provider, true).Code)
	requestForm.Set("code_verifier", verifier)
	codeResponse := sendToken(requestForm, protocolKey, provider, true)
	require.Equal(t, 200, codeResponse.Code, codeResponse.Body.String())
	var codeTokens walletTokens
	require.NoError(t, json.Unmarshal(codeResponse.Body.Bytes(), &codeTokens))
	require.NotEmpty(t, codeTokens.Access)
	codeTokens.Nonce, err = f.h.issueCredentialNonce(ctx, f.org.Slug)
	require.NoError(t, err)
	signedCredential := issue(codeTokens)
	require.Equal(t, 200, signedCredential.Code, signedCredential.Body.String())

	old := federatedTokens(tokenRequest(newOffer(), protocolKey, provider, true))
	settings.Wallet.RequiredMarks[federation.WalletProviderRole] = []string{kind, kind + "/second"}
	current = update(f.org.ID, current, settings)
	require.Equal(t, 401, issue(old).Code)
	_ = current
}
