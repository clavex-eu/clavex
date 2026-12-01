package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/spid"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestSPIDLifecycleNative(t *testing.T) {
	binary, dsn, redisAddr := os.Getenv("FID04_NATIVE_BINARY"), os.Getenv("TEST_DATABASE_URL"), os.Getenv("FID04_NATIVE_REDIS")
	if binary == "" || dsn == "" || redisAddr == "" {
		t.Skip("owned schema 209 PostgreSQL, Redis and native server required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Contains(t, []string{"clavex_fid04_owned", "clavex_fid04_owned_review"}, db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(redisAddr, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: redisAddr})
	defer cache.Close()
	sessions := session.NewStore(cache)
	var schema int
	require.NoError(t, pool.QueryRow(ctx, `SELECT version FROM public.schema_migrations WHERE NOT dirty`).Scan(&schema))
	require.GreaterOrEqual(t, schema, 210)

	org, err := repository.NewOrgRepository(pool).Create(ctx, "Owned SPID fixture", "fid04-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	users := repository.NewUserRepository(pool)
	person, err := users.Create(ctx, org.ID, "fixture-account@example.test", nil, nil)
	require.NoError(t, err)
	password := rand.Text() + rand.Text()
	require.NoError(t, users.SetPassword(ctx, person.ID, password))
	const callback = "https://rp.example.test/callback"
	rp, _, err := repository.NewClientRepository(pool).Create(ctx, org.ID, "", "Owned RP", []string{callback}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	idps := repository.NewSPIDRepository(pool)
	_, err = idps.UpsertSPIDConfig(ctx, &models.SPIDConfig{OrgID: org.ID, AuthnLevel: 2, AttributeSet: spid.AttributeSetMinimo, IsActive: true})
	require.NoError(t, err)
	folder := t.TempDir()
	bind, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := bind.Addr().String()
	require.NoError(t, bind.Close())
	base := "https://" + addr
	tenant := base + "/" + org.Slug
	entity := base + "/spid/metadata"
	acs := base + "/spid/callback"
	tlsKey := newSwedenTestKey(t, folder, "tls", x509.KeyUsageDigitalSignature, true)
	signing := newSwedenTestKey(t, folder, "sp-signing", x509.KeyUsageDigitalSignature, false)
	idp := newSwedenTestKey(t, folder, "spid-idp", x509.KeyUsageDigitalSignature, false)
	signingCert, err := os.ReadFile(signing.certPath)
	require.NoError(t, err)
	signingKey, err := os.ReadFile(signing.keyPath)
	require.NoError(t, err)
	certString, keyString := string(signingCert), string(signingKey)
	registration, err := idps.UpsertSPIDInstanceConfig(ctx, &models.SPIDInstanceConfig{EntityID: entity, EntityType: "private", OrgName: "Native fixture", OrgDisplayName: "Native fixture", OrgLocality: "Rome", OrgURL: "https://spid.example.test", ContactEmail: "fixture@example.test", SpCertPem: &certString, SpKeyPem: &keyString})
	require.NoError(t, err)
	issuer := "https://" + strings.ToLower(rand.Text()[:10]) + ".example.test/spid"
	idpXML := fmt.Sprintf(`<md:EntityDescriptor xmlns:md="%s" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="%s"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`, swedenTestMetadata, issuer, swedenTestProtocol, base64.StdEncoding.EncodeToString(idp.der), issuer)
	var idpID string
	require.NoError(t, pool.QueryRow(ctx, `INSERT INTO spid_idp_registry(entity_id,display_name,metadata_url,metadata_xml,metadata_fetched_at)
		VALUES($1,'Synthetic SPID issuer',$2,$3,now()) RETURNING id`, issuer, base+"/fixture/no-remote-metadata", idpXML).Scan(&idpID))

	secret := rand.Text() + rand.Text()
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg := map[string]any{
		"http":            map[string]any{"addr": addr, "base_domain": "127.0.0.1", "tls_cert_file": tlsKey.certPath, "tls_key_file": tlsKey.keyPath},
		"database":        map[string]any{"mode": "external", "dsn": dsn},
		"redis":           map[string]any{"addr": redisAddr},
		"auth":            map[string]any{"admin_secret": secret, "issuer_base": base, "key_encryption_key": base64.RawURLEncoding.EncodeToString(kek[:]), "signing_key_file": signing.keyPath},
		"usage_reporting": map[string]any{"enabled": false},
		"shield":          map[string]any{"threat_feed": map[string]any{"enabled": false}},
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	configFile := filepath.Join(folder, "server.json")
	require.NoError(t, os.WriteFile(configFile, raw, 0600))
	cmd := exec.CommandContext(ctx, binary, "-config", configFile)
	for _, val := range os.Environ() {
		if !strings.HasPrefix(val, "CLAVEX_") {
			cmd.Env = append(cmd.Env, val)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false")
	logfile, err := os.CreateTemp(swedenLogDirectory(folder), "spid-native-*.log")
	require.NoError(t, err)
	defer logfile.Close()
	cmd.Stdout, cmd.Stderr = logfile, logfile
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	cert, err := x509.ParseCertificate(tlsKey.der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer browser.CloseIdleConnections()
	require.Eventually(t, func() bool {
		r, err := browser.Get(tenant + "/.well-known/openid-configuration")
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 200
	}, 20*time.Second, 200*time.Millisecond)

	send := func(method, where, origin, authorization string, body io.Reader, content string, want int) ([]byte, *http.Response) {
		t.Helper()
		req, err := http.NewRequest(method, where, body)
		require.NoError(t, err)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if authorization != "" {
			req.Header.Set("Authorization", "Bearer "+authorization)
		}
		if content != "" {
			req.Header.Set("Content-Type", content)
		}
		res, err := browser.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.Equal(t, want, res.StatusCode, "%s %s: %.250s", method, req.URL.Path, b)
		return b, res
	}
	form := func(where string, values url.Values, origin string, want int) ([]byte, *http.Response) {
		return send("POST", where, origin, "", strings.NewReader(values.Encode()), "application/x-www-form-urlencoded", want)
	}
	path := base + "/api/v1/organizations/" + org.ID.String()
	admin := middleware.Claims{OrgID: org.ID.String(), IsAdmin: true, RegisteredClaims: jwt.RegisteredClaims{Subject: person.ID.String(), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, admin).SignedString([]byte(secret))
	require.NoError(t, err)
	metadataBefore, _ := send("GET", base+"/spid/metadata", "", "", nil, "", 200)
	platform := admin
	platform.OrgID, platform.IsSuperAdmin = "", true
	platformToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, platform).SignedString([]byte(secret))
	require.NoError(t, err)
	const configPath = "/api/v1/spid/instance-config"
	send("GET", base+configPath, "", token, nil, "", 403)
	currentJSON, _ := send("GET", base+configPath, "", platformToken, nil, "", 200)
	require.NotContains(t, string(currentJSON), "PRIVATE KEY")
	var current models.SPIDInstanceConfig
	require.NoError(t, json.Unmarshal(currentJSON, &current))
	require.Equal(t, entity, current.EntityID)
	update, err := json.Marshal(current)
	require.NoError(t, err)
	send("PUT", base+configPath, "", token, bytes.NewReader(update), "application/json", 403)
	send("PUT", base+configPath, "", platformToken, strings.NewReader(`{}`), "application/json", 422)
	saved, _ := send("PUT", base+configPath, "", platformToken, bytes.NewReader(update), "application/json", 200)
	require.NotContains(t, string(saved), "PRIVATE KEY")
	require.NoError(t, json.Unmarshal(saved, &current))
	registration.UpdatedAt = current.UpdatedAt
	send("GET", base+"/api/v1/spid/metadata", "", token, nil, "", 403)
	adminMetadata, resp := send("GET", base+"/api/v1/spid/metadata", "", platformToken, nil, "", 200)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/samlmetadata+xml")
	require.Contains(t, string(adminMetadata), base64.StdEncoding.EncodeToString(signing.der))
	const importPath = "/api/v1/spid/instance-config/import-credential"
	importBody := func(timestamp time.Time) io.Reader {
		body, err := json.Marshal(map[string]time.Time{"expected_updated_at": timestamp})
		require.NoError(t, err)
		return bytes.NewReader(body)
	}
	send("POST", base+importPath, "", token, importBody(registration.UpdatedAt), "application/json", 403)
	send("POST", base+importPath, "", platformToken, importBody(registration.UpdatedAt.Add(-time.Second)), "application/json", 409)
	importedBody, _ := send("POST", base+importPath, "", platformToken, importBody(registration.UpdatedAt), "application/json", 200)
	require.NotContains(t, string(importedBody), "PRIVATE KEY")
	var imported models.SPIDInstanceConfig
	require.NoError(t, json.Unmarshal(importedBody, &imported))
	require.NotNil(t, imported.ManagedCredentialID)
	require.Equal(t, entity, imported.EntityID)
	send("POST", base+importPath, "", platformToken, importBody(registration.UpdatedAt), "application/json", 409)
	metadataAfter, _ := send("GET", base+"/spid/metadata", "", "", nil, "", 200)
	registeredDER := base64.StdEncoding.EncodeToString(signing.der)
	require.Contains(t, string(metadataBefore), registeredDER)
	require.Contains(t, string(metadataAfter), registeredDER)
	var sealed bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT s.sp_key_pem IS NULL AND k.org_id IS NULL AND octet_length(k.key_enc)>28
	    FROM spid_instance_config s JOIN signing_keys k ON k.id=s.managed_credential_id
	    WHERE s.id=$1 AND k.key_use='saml-spid-platform'`, imported.ID).Scan(&sealed))
	require.True(t, sealed)
	send("PUT", path+"/spid/identity-policy", "", token, strings.NewReader(`{"policy":"compatibility","self_service_linking":true,"verified_attribute_matching":false,"expected_revision":0}`), "application/json", 200)

	linkURL := tenant + "/account/federation/spid/link"
	form(tenant+"/account/login", url.Values{"email": {person.Email}, "password": {password}}, base, 302)
	form(linkURL, url.Values{"password": {password}}, "https://wrong.example.test", 403)
	chooser, _ := form(linkURL, url.Values{"password": {password}}, base, 200)
	challenge := spidFormField(t, chooser, "challenge")
	launch, _ := form(tenant+"/spid/enrollment/start", url.Values{"idp_id": {idpID}, "challenge": {challenge}}, base, 200)
	postAssertion := func(page []byte, subject, email string, want int) *http.Response {
		rid := spidFormField(t, page, "RelayState")
		requestXML, err := base64.StdEncoding.DecodeString(spidFormField(t, page, "SAMLRequest"))
		require.NoError(t, err)
		request := etree.NewDocument()
		require.NoError(t, request.ReadFromBytes(requestXML))
		requestID := request.Root().SelectAttrValue("ID", "")
		require.NotEmpty(t, requestID)
		raw := signedSPIDFixture(t, idp, issuer, entity, acs, requestID, subject, email)
		_, res := form(acs, url.Values{"RelayState": {rid}, "SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}}, "", want)
		return res
	}
	after := postAssertion(launch, "verified-issuer-scoped-fixture", "unrelated@example.test", 303)
	confirm, err := after.Location()
	require.NoError(t, err)
	require.Empty(t, confirm.Query().Get("code"))
	send("GET", confirm.String(), "", "", nil, "", 200)
	form(confirm.String(), nil, base, 303)
	form(confirm.String(), nil, base, 403)

	verifier := rand.Text() + rand.Text()
	check := sha256.Sum256([]byte(verifier))
	beginLogin := func(subject, email string, want int) (*http.Response, string) {
		login := &session.LoginSession{ID: rand.Text(), OrgID: org.ID.String(), OrgSlug: org.Slug, ClientID: rp.ClientID, RedirectURI: callback,
			Scope: "openid", ResponseType: "code", ResponseMode: "query", PKCEChallenge: base64.RawURLEncoding.EncodeToString(check[:]), PKCEMethod: "S256", CreatedAt: time.Now()}
		require.NoError(t, sessions.SaveLoginSession(ctx, login, time.Minute))
		page, _ := send("GET", tenant+"/spid/sso/"+idpID+"?login_session_id="+login.ID, "", "", nil, "", 200)
		return postAssertion(page, subject, email, want), login.ID
	}
	subjectFor := func(upstream *http.Response) string {
		resume, err := upstream.Location()
		require.NoError(t, err)
		_, codeRes := send("GET", resume.String(), "", "", nil, "", 302)
		redirect, err := codeRes.Location()
		require.NoError(t, err)
		values := url.Values{"grant_type": {"authorization_code"}, "client_id": {rp.ClientID}, "redirect_uri": {callback}, "code": {redirect.Query().Get("code")}, "code_verifier": {verifier}}
		wire, _ := form(tenant+"/token", values, "", 200)
		var issued struct {
			Access string `json:"access_token"`
		}
		require.NoError(t, json.Unmarshal(wire, &issued))
		claims, _ := send("GET", tenant+"/userinfo", "", issued.Access, nil, "", 200)
		var identity struct{ Sub string }
		require.NoError(t, json.Unmarshal(claims, &identity))
		return identity.Sub

	}
	upstream, _ := beginLogin("verified-issuer-scoped-fixture", "different-address@example.test", 302)
	require.Equal(t, person.ID.String(), subjectFor(upstream))

	beginLogin("different-subject-existing-account", "fixture-account@example.test", 403)
	send("PUT", path+"/spid/identity-policy", "", token, strings.NewReader(`{"policy":"compatibility","self_service_linking":true,"verified_attribute_matching":true,"expected_revision":1}`), "application/json", 200)
	body := strings.NewReader(fmt.Sprintf(`{"user_id":"%s"}`, person.ID))
	enrollPath := path + "/identity-providers/spid/enrollments"
	payload, _ := send("POST", enrollPath, "", token, body, "application/json", 201)
	var enrollment struct{ ID, Challenge string }
	require.NoError(t, json.Unmarshal(payload, &enrollment))
	launch, _ = form(tenant+"/spid/enrollment/start", url.Values{"idp_id": {idpID}, "challenge": {enrollment.Challenge}}, base, 200)
	postAssertion(launch, "explicitly-enrolled-attribute-subject", "unrelated@example.test", 204)
	send("POST", enrollPath+"/"+enrollment.ID+"/decision", "", token, strings.NewReader(`{"approve":true,"authorize_attribute":true}`), "application/json", 204)
	withVerifiedAttribute, _ := beginLogin("new-subject-same-verified-national-attribute", "different-again@example.test", 302)
	require.Equal(t, person.ID.String(), subjectFor(withVerifiedAttribute))

	var bindingID uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `SELECT b.id FROM federated_identity_bindings b WHERE b.org_id=$1 AND b.user_id=$2 AND b.revoked_at IS NULL AND b.verified_attribute_digest IS NULL`, org.ID, person.ID).Scan(&bindingID))
	send("POST", path+"/identity-providers/spid/bindings/"+bindingID.String()+"/revoke", "", token, nil, "application/json", 204)
	beginLogin("verified-issuer-scoped-fixture", "fixture-account@example.test", 403)
	issuedBeforeRevocation, _ := beginLogin("explicitly-enrolled-attribute-subject", "unrelated@example.test", 302)
	resume, err := issuedBeforeRevocation.Location()
	require.NoError(t, err)
	_, codeResponse := send("GET", resume.String(), "", "", nil, "", 302)
	redirect, err := codeResponse.Location()
	require.NoError(t, err)
	pendingCode := redirect.Query().Get("code")
	require.NotEmpty(t, pendingCode)
	require.NoError(t, repository.NewSigningKeyRepository(pool).TransitionFederationCredential(ctx, nil, *imported.ManagedCredentialID, "revoked"))
	form(tenant+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {rp.ClientID}, "redirect_uri": {callback},
		"code": {pendingCode}, "code_verifier": {verifier}}, "", 400)

	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1`, org.ID).Scan(&count))
	require.Equal(t, 1, count)

}

func spidFormField(t *testing.T, page []byte, field string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `" value="([^"]+)"`).FindSubmatch(page)
	require.Len(t, m, 2)
	return html.UnescapeString(string(m[1]))
}

func signedSPIDFixture(t *testing.T, idp swedenTestKey, issuer, audience, acs, requestID, subject, email string) []byte {
	t.Helper()
	now := time.Now().UTC().Add(-time.Second)
	timestamp := now.Format(time.RFC3339)
	timeout := now.Add(2 * time.Minute).Format(time.RFC3339)
	assertion := etree.NewDocument()
	require.NoError(t, assertion.ReadFromString(fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="_%s" Version="2.0" IssueInstant="%s">
	<saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID>transient-fixture</saml:NameID>
	<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject>
	<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>
	<saml:AuthnStatement AuthnInstant="%s"><saml:AuthnContext><saml:AuthnContextClassRef>%s</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
	<saml:AttributeStatement><saml:Attribute Name="spidCode"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute>
	<saml:Attribute Name="fiscalNumber"><saml:AttributeValue>TINIT-AAAAAAAAAAAAAAAA</saml:AttributeValue></saml:Attribute>
	<saml:Attribute Name="email"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`,
		swedenTestAssertion, uuid.NewString(), timestamp, issuer, requestID, acs, timeout, timestamp, timeout, audience, timestamp, spid.SpidL2, subject, email)))
	signedAssertion := etree.NewDocument()
	require.NoError(t, signedAssertion.ReadFromBytes(idp.signed(t, assertion.Root())))
	response := etree.NewDocument()
	require.NoError(t, response.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="_%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">
	<saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>`,
		swedenTestProtocol, swedenTestAssertion, uuid.NewString(), timestamp, acs, requestID, issuer)))
	response.Root().AddChild(signedAssertion.Root())
	return idp.signed(t, response.Root())
}
