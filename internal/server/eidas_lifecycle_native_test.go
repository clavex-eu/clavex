package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/clavex-eu/clavex/internal/eidas"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestEidasLifecycleNative(t *testing.T) {
	binary, dsn, cacheAddr := os.Getenv("FID05_NATIVE_BINARY"), os.Getenv("FID05_NATIVE_DSN"), os.Getenv("FID05_NATIVE_REDIS")
	if binary == "" || dsn == "" || cacheAddr == "" {
		t.Skip("owned schema 206 PostgreSQL, Redis and native server required")
	}
	cfgDB, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fid05_owned", cfgDB.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", cfgDB.ConnConfig.Host)
	require.True(t, strings.HasPrefix(cacheAddr, "127.0.0.1:"))
	cfgDB.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, cfgDB)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: cacheAddr})
	defer cache.Close()
	sessions := session.NewStore(cache)
	var schema int
	require.NoError(t, pool.QueryRow(ctx, `SELECT version FROM public.schema_migrations WHERE NOT dirty`).Scan(&schema))
	require.GreaterOrEqual(t, schema, 206)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned eIDAS fixture", "fid05-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	local, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "already-enrolled@example.test", nil, nil)
	require.NoError(t, err)
	const redirect = "https://rp.example.test/callback"
	rp, _, err := repository.NewClientRepository(pool).Create(ctx, org.ID, "", "Owned eIDAS RP", []string{redirect}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	dir := t.TempDir()
	bind, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := bind.Addr().String()
	require.NoError(t, bind.Close())
	base := "https://" + addr
	tenant := base + "/" + org.Slug
	entity := tenant + "/eidas/metadata"
	acs := tenant + "/eidas/callback"
	const issuer = "https://fixture-node.example.test/idp"
	tlsKey := newSwedenTestKey(t, dir, "tls", x509.KeyUsageDigitalSignature, true)
	idp := newSwedenTestKey(t, dir, "eidas-idp", x509.KeyUsageDigitalSignature, false)
	spKey := newSwedenTestKey(t, dir, "eidas-sp", x509.KeyUsageDigitalSignature, false)
	read := func(path string) string { b, err := os.ReadFile(path); require.NoError(t, err); return string(b) }
	spCert, spPEM := read(spKey.certPath), read(spKey.keyPath)
	conf, err := repository.NewEidasRepository(pool).Upsert(ctx, &models.EidasConfig{OrgID: org.ID, EntityID: entity, ACSURL: acs,
		EidasNodeURL: "https://fixture-node.example.test/sso", RequestedLoA: eidas.LoASubstantial, IsActive: true,
		SpCertPem: spCert, SpKeyPem: spPEM, IdpCertPem: read(idp.certPath), OrgName: "Fixture", OrgDisplayName: "Fixture",
		OrgURL: "https://example.test", ContactEmail: "test@example.test"})
	require.NoError(t, err)
	adminSecret := rand.Text() + rand.Text()
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg := map[string]any{
		"http":            map[string]any{"addr": addr, "base_domain": "127.0.0.1", "tls_cert_file": tlsKey.certPath, "tls_key_file": tlsKey.keyPath},
		"database":        map[string]any{"mode": "external", "dsn": dsn},
		"redis":           map[string]any{"addr": cacheAddr},
		"auth":            map[string]any{"admin_secret": adminSecret, "issuer_base": base, "key_encryption_key": base64.RawURLEncoding.EncodeToString(kek[:]), "signing_key_file": spKey.keyPath},
		"usage_reporting": map[string]any{"enabled": false},
		"shield":          map[string]any{"threat_feed": map[string]any{"enabled": false}},
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	configFile := filepath.Join(dir, "server.json")
	require.NoError(t, os.WriteFile(configFile, raw, 0600))
	cmd := exec.CommandContext(ctx, binary, "-config", configFile)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CLAVEX_") {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false")
	lf, err := os.CreateTemp(swedenLogDirectory(dir), "eidas-native-*.log")
	require.NoError(t, err)
	defer lf.Close()
	cmd.Stdout, cmd.Stderr = lf, lf
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	webCert, err := x509.ParseCertificate(tlsKey.der)
	require.NoError(t, err)
	trusted := x509.NewCertPool()
	trusted.AddCert(webCert)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer browser.CloseIdleConnections()
	require.Eventually(t, func() bool {
		r, err := browser.Get(tenant + "/.well-known/openid-configuration")
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 200
	}, 20*time.Second, 200*time.Millisecond)

	req := func(method, endpoint, auth, typ string, body io.Reader, want int) ([]byte, *http.Response) {
		t.Helper()
		r, err := http.NewRequest(method, endpoint, body)
		require.NoError(t, err)
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		if typ != "" {
			r.Header.Set("Content-Type", typ)
		}
		resp, err := browser.Do(r)
		require.NoError(t, err)
		defer resp.Body.Close()
		payload, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, want, resp.StatusCode, "%s %s", method, r.URL.Path)
		return payload, resp
	}
	path := base + "/api/v1/organizations/" + org.ID.String()
	claims := middleware.Claims{OrgID: org.ID.String(), IsAdmin: true, RegisteredClaims: jwt.RegisteredClaims{Subject: local.ID.String(), ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Minute))}}
	admin, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(adminSecret))
	require.NoError(t, err)
	adminJSON := func(method, url string, input any, want int) []byte {
		t.Helper()
		body, err := json.Marshal(input)
		require.NoError(t, err)
		b, _ := req(method, path+url, admin, "application/json", bytes.NewReader(body), want)
		return b
	}
	form := func(path string, body url.Values, want int) *http.Response {
		t.Helper()
		_, r := req("POST", path, "", "application/x-www-form-urlencoded", strings.NewReader(body.Encode()), want)
		return r
	}
	verifyBundIDSAMLCustody(t, pool, org.ID, path, base, req, adminJSON, admin, dir)

	metaBefore, _ := req("GET", path+"/eidas/metadata", admin, "", nil, 200)
	adminJSON("POST", "/eidas/credentials/import", map[string]any{"expected_updated_at": conf.UpdatedAt.Add(-time.Second)}, 409)
	raw = adminJSON("POST", "/eidas/credentials/import", map[string]any{"expected_updated_at": conf.UpdatedAt}, 200)
	require.NotContains(t, string(raw), "PRIVATE KEY")
	var imported models.EidasConfig
	require.NoError(t, json.Unmarshal(raw, &imported))
	require.NotNil(t, imported.ManagedSigningID)
	metaAfter, _ := req("GET", path+"/eidas/metadata", admin, "", nil, 200)
	require.Equal(t, metaBefore, metaAfter)
	var sealed []byte
	var retained string
	var legacyEmpty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT k.key_enc,k.certificate_sha256,c.sp_key_pem='' FROM identity.signing_keys k
		JOIN eidas_configs c ON c.managed_signing_id=k.id AND c.org_id=k.org_id WHERE k.id=$1`, imported.ManagedSigningID).Scan(&sealed, &retained, &legacyEmpty))
	fp := sha256.Sum256(spKey.der)
	require.Equal(t, hex.EncodeToString(fp[:]), retained)
	require.True(t, legacyEmpty)
	require.NotContains(t, string(sealed), "PRIVATE KEY")
	creds := adminJSON("GET", "/federation-credentials", nil, 200)
	require.Contains(t, string(creds), conf.ID.String())
	adminJSON("PUT", "/eidas/identity-policy", map[string]any{"expected_revision": 0, "settings": map[string]any{"policy": "binding-only", "issuer": issuer}}, 200)
	enroll := "/identity-providers/eidas/enrollments"
	var row struct{ ID, Challenge string }
	require.NoError(t, json.Unmarshal(adminJSON("POST", enroll, map[string]any{"user_id": local.ID}, 201), &row))
	launch := form(tenant+"/eidas/enrollment/start", url.Values{"challenge": {row.Challenge}}, 302)
	post := func(redirect *http.Response, subject string, duplicate bool, want int) *http.Response {
		address, err := redirect.Location()
		require.NoError(t, err)
		q := address.Query()
		relay := q.Get("RelayState")
		require.NotEmpty(t, relay)
		prior, err := cache.Get(ctx, "clavex:eidas_state:"+relay).Bytes()
		require.NoError(t, err)
		var state session.EidasState
		require.NoError(t, json.Unmarshal(prior, &state))
		signed := signedEidasLifecycleFixture(t, idp, issuer, entity, acs, state.RequestID, subject, duplicate)
		return form(acs, url.Values{"RelayState": {relay}, "SAMLResponse": {base64.StdEncoding.EncodeToString(signed)}}, want)
	}
	post(launch, "DE/IT/owned-synthetic-id", false, 204)
	adminJSON("POST", enroll+"/"+row.ID+"/decision", map[string]bool{"approve": true}, 204)
	verifier := rand.Text() + rand.Text()
	hashed := sha256.Sum256([]byte(verifier))
	login := func(subject string, duplicate bool, want int) *http.Response {
		s := &session.LoginSession{ID: rand.Text(), OrgID: org.ID.String(), OrgSlug: org.Slug, ClientID: rp.ClientID,
			RedirectURI: redirect, Scope: "openid", ResponseType: "code", ResponseMode: "query", PKCEChallenge: base64.RawURLEncoding.EncodeToString(hashed[:]), PKCEMethod: "S256", CreatedAt: time.Now()}
		require.NoError(t, sessions.SaveLoginSession(ctx, s, time.Minute))
		_, r := req("GET", tenant+"/eidas/sso?login_session_id="+s.ID, "", "", nil, 302)
		return post(r, subject, duplicate, want)
	}
	issue := func() *url.URL {
		r := login("DE/IT/owned-synthetic-id", false, 302)
		to, err := r.Location()
		require.NoError(t, err)
		_, completed := req("GET", to.String(), "", "", nil, 302)
		to, err = completed.Location()
		require.NoError(t, err)
		require.NotEmpty(t, to.Query().Get("code"))
		return to
	}
	redeem := func(code *url.URL, want int) []byte {
		p, _ := req("POST", tenant+"/token", "", "application/x-www-form-urlencoded", strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "client_id": {rp.ClientID}, "redirect_uri": {redirect}, "code": {code.Query().Get("code")}, "code_verifier": {verifier},
		}.Encode()), want)
		return p
	}
	var token struct {
		Access string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(redeem(issue(), 200), &token))
	userInfo, _ := req("GET", tenant+"/userinfo", token.Access, "", nil, 200)
	var result struct{ Sub string }
	require.NoError(t, json.Unmarshal(userInfo, &result))
	require.Equal(t, local.ID.String(), result.Sub)
	login("DE/IT/unknown-id", false, 403)
	login("DE/IT/owned-synthetic-id", true, 403)
	outstanding := issue()
	adminJSON("POST", "/federation-credentials/"+imported.ManagedSigningID.String()+"/state", map[string]string{"state": "revoked"}, 204)
	redeem(outstanding, 400)
	req("GET", path+"/eidas/metadata", admin, "", nil, 503)
}

func signedEidasLifecycleFixture(t *testing.T, idp swedenTestKey, issuer, entity, acs, request, person string, duplicate bool) []byte {
	t.Helper()
	now := time.Now().UTC().Add(-time.Second)
	ts := now.Format(time.RFC3339)
	end := now.Add(2 * time.Minute).Format(time.RFC3339)
	attr := fmt.Sprintf(`<saml:Attribute Name="%s"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>`, eidas.AttrPersonIdentifier, person)
	if duplicate {
		attr += attr
	}
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="_%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">
	<saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
	<saml:Assertion ID="_%s" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer>
	<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">synthetic-transaction</saml:NameID>
	<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject>
	<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>
	<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
	<saml:AttributeStatement>%s</saml:AttributeStatement></saml:Assertion></samlp:Response>`,
		swedenTestProtocol, swedenTestAssertion, uuid.NewString(), ts, acs, request, issuer, uuid.NewString(), ts, issuer, request, acs, end, ts, end, entity, ts, eidas.LoASubstantial, attr)))
	return idp.signed(t, doc.Root())
}

func verifyBundIDSAMLCustody(t *testing.T, pool *pgxpool.Pool, org uuid.UUID, path, base string,
	req func(string, string, string, string, io.Reader, int) ([]byte, *http.Response),
	adminJSON func(string, string, any, int) []byte, admin, dir string) {
	t.Helper()
	fixture := newSwedenTestKey(t, dir, "bundid-registered", x509.KeyUsageDigitalSignature, false)
	public, err := os.ReadFile(fixture.certPath)
	require.NoError(t, err)
	private, err := os.ReadFile(fixture.keyPath)
	require.NoError(t, err)
	defer clear(private)
	cert, key := string(public), string(private)
	config, err := repository.NewBundIDSAMLRepository(pool).UpsertConfig(t.Context(), &models.BundIDSAMLConfig{
		OrgID: org, EntityID: base + "/fixture-bundid-metadata", OrgName: "Fixture", OrgDisplayName: "Fixture",
		OrgURL: "https://example.test", ContactEmail: "fixture@example.test", Environment: "integration", MinLoA: "substantial",
		AttributeSet: []string{}, SpCertPem: &cert, SpKeyPem: &key, IsActive: true,
	})
	require.NoError(t, err)
	before, _ := req("GET", path+"/bundid-saml/metadata", admin, "", nil, 200)
	const importPath = "/identity-providers/bundid-saml/import-credential"
	adminJSON("POST", importPath, map[string]any{"expected_updated_at": config.UpdatedAt.Add(-time.Second)}, 409)
	body := adminJSON("POST", importPath, map[string]any{"expected_updated_at": config.UpdatedAt}, 200)
	require.NotContains(t, string(body), "PRIVATE KEY")
	var imported models.BundIDSAMLConfig
	require.NoError(t, json.Unmarshal(body, &imported))
	require.NotNil(t, imported.ManagedCredentialID)
	adminJSON("POST", importPath, map[string]any{"expected_updated_at": config.UpdatedAt}, 409)
	after, _ := req("GET", path+"/bundid-saml/metadata", admin, "", nil, 200)
	require.Equal(t, before, after)
	hash := sha256.Sum256(fixture.der)
	var sealed bool
	var fingerprint string
	require.NoError(t, pool.QueryRow(t.Context(), `SELECT c.sp_key_pem IS NULL AND octet_length(k.key_enc)>28,k.certificate_sha256
		FROM bundid_saml_configs c JOIN signing_keys k ON k.id=c.managed_credential_id AND k.org_id=c.org_id
		WHERE c.org_id=$1 AND k.key_use='saml-bundid-legacy-pair'`, org).Scan(&sealed, &fingerprint))
	require.True(t, sealed)
	require.Equal(t, hex.EncodeToString(hash[:]), fingerprint)
	credentials := repository.NewSigningKeyRepository(pool)
	require.NoError(t, credentials.TransitionFederationCredential(t.Context(), &org, *imported.ManagedCredentialID, "revoked"))
	req("GET", path+"/bundid-saml/metadata", admin, "", nil, 500)
	t.Log("BundID SAML managed import preserved exact metadata, removed legacy private key, and honoured revocation")
}
