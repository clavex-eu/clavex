package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

func TestEnterpriseSAMLKeycloakNative(t *testing.T) {
	binary, dsn, cache, lab := os.Getenv("FID07_BINARY"), os.Getenv("FID07_DSN"), os.Getenv("FID07_REDIS"), os.Getenv("FID07_KEYCLOAK_LAB")
	if binary == "" || dsn == "" || cache == "" || lab == "" {
		t.Skip("owned schema 211 PostgreSQL, Redis, native server and Keycloak required")
	}
	ctx := t.Context()
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fid07_owned", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(cache, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	redisClient := redis.NewClient(&redis.Options{Addr: cache})
	defer redisClient.Close()
	sessions := session.NewStore(redisClient)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Enterprise SAML fixture", "fid07-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	operator, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "operator@example.test", nil, nil)
	require.NoError(t, err)
	local, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "local-bound@example.test", nil, nil)
	require.NoError(t, err)
	const redirect = "https://rp.example.test/callback"
	app, _, err := repository.NewClientRepository(pool).Create(ctx, org.ID, "", "Enterprise RP", []string{redirect}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE oidc_clients SET require_pkce=true WHERE org_id=$1 AND client_id=$2`, org.ID, app.ClientID)
	require.NoError(t, err)
	kek := sha256.Sum256([]byte(rand.Text()))
	kekText := base64.RawURLEncoding.EncodeToString(kek[:])
	encryptor, err := federation.CredentialEncryptor(kekText)
	require.NoError(t, err)
	sign, err := federation.GenerateCredential(encryptor, &org.ID, repository.SAMLRequestSigning)
	require.NoError(t, err)
	dec, err := federation.GenerateCredential(encryptor, &org.ID, repository.SAMLDecryption)
	require.NoError(t, err)
	keys := repository.NewSigningKeyRepository(pool)
	require.NoError(t, keys.InsertFederationCredential(ctx, sign))
	require.NoError(t, keys.InsertFederationCredential(ctx, dec))
	dir := t.TempDir()
	localTLS := newSwedenTestKey(t, dir, "backend", x509.KeyUsageDigitalSignature, true)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	base := "https://" + addr
	tenant := base + "/" + org.Slug
	secret := rand.Text() + rand.Text()
	cfg, err := json.Marshal(map[string]any{
		"http":     map[string]any{"addr": addr, "base_domain": "127.0.0.1", "tls_cert_file": localTLS.certPath, "tls_key_file": localTLS.keyPath},
		"database": map[string]any{"mode": "external", "dsn": dsn}, "redis": map[string]any{"addr": cache},
		"auth":            map[string]any{"admin_secret": secret, "issuer_base": base, "key_encryption_key": kekText, "signing_key_file": localTLS.keyPath},
		"usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}},
	})
	require.NoError(t, err)
	cfgPath := filepath.Join(dir, "backend.json")
	require.NoError(t, os.WriteFile(cfgPath, cfg, 0600))
	cmd := exec.CommandContext(ctx, binary, "-config", cfgPath)
	cmd.Env = append(os.Environ(), "CLAVEX_RUN_MIGRATIONS=false")
	log, err := os.CreateTemp(swedenLogDirectory(dir), "enterprise-saml-native-*.log")
	require.NoError(t, err)
	defer log.Close()
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	roots := x509.NewCertPool()
	pin, err := os.ReadFile(filepath.Join(lab, "keycloak", "cert.pem"))
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(pin))
	cert, err := x509.ParseCertificate(localTLS.der)
	require.NoError(t, err)
	roots.AddCert(cert)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Timeout: 12 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer browser.CloseIdleConnections()
	require.Eventually(t, func() bool {
		resp, err := browser.Get(tenant + "/.well-known/openid-configuration")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}, 25*time.Second, 200*time.Millisecond)
	const kc = "https://127.0.0.1:18454"
	adminKey, err := os.ReadFile(filepath.Join(lab, "keycloak-admin"))
	require.NoError(t, err)
	send := func(method, where, auth, typ string, body io.Reader, want int) ([]byte, *http.Response) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, where, body)
		require.NoError(t, err)
		if method == "POST" && strings.HasPrefix(where, tenant+"/account/") {
			req.Header.Set("Origin", base)
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if typ != "" {
			req.Header.Set("Content-Type", typ)
		}
		res, err := browser.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		if want != 0 {
			require.Equal(t, want, res.StatusCode, "%s %s", method, req.URL.Path)
		}
		return data, res
	}
	form := func(where string, values url.Values, want int) ([]byte, *http.Response) {
		return send("POST", where, "", "application/x-www-form-urlencoded", strings.NewReader(values.Encode()), want)
	}
	postJSON := func(method, where, token string, payload any, want int) []byte {
		b, err := json.Marshal(payload)
		require.NoError(t, err)
		raw, _ := send(method, where, token, "application/json", bytes.NewReader(b), want)
		return raw
	}
	kcRaw, _ := form(kc+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {"fixture-admin"}, "password": {string(adminKey)}}, 200)
	var kcToken struct {
		Access string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(kcRaw, &kcToken))
	realm := org.Slug
	issuer := kc + "/realms/" + realm
	postJSON("POST", kc+"/admin/realms", kcToken.Access, map[string]any{"realm": realm, "enabled": true, "sslRequired": "none", "users": []map[string]any{
		{"username": "fid07-test", "enabled": true, "email": "fixture@example.test", "firstName": "Synthetic", "lastName": "Identity", "credentials": []map[string]any{{"type": "password", "value": "fixture-owned-password", "temporary": false}}},
	}}, 201)
	md, _ := send("GET", issuer+"/protocol/saml/descriptor", "", "", nil, 200)
	digest := sha256.Sum256(md)
	admin := middleware.Claims{OrgID: org.ID.String(), IsAdmin: true, RegisteredClaims: jwt.RegisteredClaims{Subject: operator.ID.String(),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(4 * time.Minute))}}
	adminJWT, err := jwt.NewWithClaims(jwt.SigningMethodHS256, admin).SignedString([]byte(secret))
	require.NoError(t, err)
	management := base + "/api/v1/organizations/" + org.ID.String() + "/identity-providers/enterprise-saml"
	const authn = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
	settings := map[string]any{"name": "Independent Keycloak", "issuer": issuer, "metadata_sha256": hex.EncodeToString(digest[:]),
		"signing_ref": "managed:" + sign.ID.String(), "encryption_ref": "managed:" + dec.ID.String(), "authn_context": authn,
		"identity_policy": "binding-only", "self_service_linking": true, "attribute_mappings": map[string]string{"urn:fixture:given": "urn:clavex:enterprise-saml:attr:given"}}
	spec := map[string]any{"client_id": app.ClientID, "enabled": true, "expected_revision": 0, "settings": settings, "metadata_xml": string(md)}
	data := postJSON("POST", management, adminJWT, spec, 200)
	var registered struct {
		ID       string
		Entity   string `json:"entity_id"`
		ACS      string
		Revision int64
	}
	require.NoError(t, json.Unmarshal(data, &registered))
	require.NotEmpty(t, registered.ID)
	spMetadata, _ := send("GET", registered.Entity, "", "", nil, 200)
	require.Contains(t, string(spMetadata), base64.StdEncoding.EncodeToString(dec.Certificate))
	require.Contains(t, string(spMetadata), base64.StdEncoding.EncodeToString(sign.Certificate))
	kcClient := map[string]any{"clientId": registered.Entity, "name": "Clavex fixture", "enabled": true, "protocol": "saml", "redirectUris": []string{registered.ACS},
		"adminUrl": registered.ACS, "attributes": map[string]string{"saml.assertion.signature": "true", "saml.server.signature": "true", "saml.client.signature": "true",
			"saml.signature.algorithm": "RSA_SHA256", "saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
			"saml_name_id_format": "persistent", "saml_force_name_id_format": "true", "saml.authnstatement": "true", "saml.force.post.binding": "true",
			"saml.encrypt": "true", "saml.signing.certificate": base64.StdEncoding.EncodeToString(sign.Certificate),
			"saml.encryption.certificate": base64.StdEncoding.EncodeToString(dec.Certificate), "saml_assertion_consumer_url_post": registered.ACS}}
	kcClient["protocolMappers"] = []map[string]any{{
		"name": "Fixture given name", "protocol": "saml", "protocolMapper": "saml-user-property-mapper",
		"config": map[string]string{"user.attribute": "firstName", "attribute.name": "urn:fixture:given", "attribute.nameformat": "URI Reference"},
	}}
	postJSON("POST", kc+"/admin/realms/"+realm+"/clients", kcToken.Access, kcClient, 201)

	upstreamUser := "fid07-test"
	expectsEncryption := true
	authenticate := func(start *http.Response, want int) (*http.Response, url.Values) {
		t.Helper()
		loc, err := start.Location()
		require.NoError(t, err)
		require.NotEmpty(t, loc.Query().Get("Signature"))
		page, _ := send("GET", loc.String(), "", "", nil, 200)
		if strings.Contains(string(page), "kc-form-login") {
			target, _ := enterpriseHTMLForm(t, page, "kc-form-login")
			var next *http.Response
			page, next = form(target, url.Values{"username": {upstreamUser}, "password": {"fixture-owned-password"}}, 0)
			for i := 0; i < 4 && next.StatusCode == 302; i++ {
				location, err := next.Location()
				require.NoError(t, err)
				require.Equal(t, "127.0.0.1:18454", location.Host)
				page, next = send("GET", location.String(), "", "", nil, 0)
			}
			require.Equal(t, 200, next.StatusCode, "complete the fixture's owned authentication")

		}
		action, fields := enterpriseHTMLForm(t, page, "")
		require.Equal(t, registered.ACS, action)
		decoded, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
		require.NoError(t, err)
		if expectsEncryption {
			require.Contains(t, string(decoded), "EncryptedAssertion")
		} else {
			require.NotContains(t, string(decoded), "EncryptedAssertion")
		}
		skey, scert, err := federation.OpenCredential(encryptor, sign)
		require.NoError(t, err)
		ekey, ecert, err := federation.OpenCredential(encryptor, dec)
		require.NoError(t, err)
		trust, err := swedenconnect.VerifyPinnedDescriptor(md, digest, issuer, time.Now())
		require.NoError(t, err)
		var tx struct{ Request swedenconnect.Request }
		state, err := redisClient.Get(ctx, "clavex:enterprise-saml:state:"+fields.Get("RelayState")).Bytes()
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(state, &tx))
		sp := swedenconnect.SP{Enterprise: true, RequireEncryption: expectsEncryption, WantAssertionsSigned: true, Tenant: org.ID.String(), Application: app.ClientID,
			EntityID: registered.Entity, ACS: registered.ACS, SigningKey: skey, SigningCertificate: scert, EncryptionKey: ekey, EncryptionCertificate: ecert}
		_, err = sp.VerifyResponse(ctx, decoded, tx.Request, registered.ACS, trust, enterpriseFixtureReplay{})
		require.NoError(t, err)

		_, reply := form(action, fields, want)
		return reply, fields
	}
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	login := func(want int) (*http.Response, url.Values) {
		t.Helper()
		record := &session.LoginSession{ID: rand.Text(), OrgSlug: org.Slug, OrgID: org.ID.String(), ClientID: app.ClientID, RedirectURI: redirect, Scope: "openid",
			ResponseType: "code", PKCEChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]), PKCEMethod: "S256"}
		require.NoError(t, sessions.SaveLoginSession(ctx, record, time.Minute))
		_, res := send("GET", tenant+"/enterprise-saml/"+registered.ID+"/start?login_session_id="+record.ID, "", "", nil, 303)
		return authenticate(res, want)
	}
	tokenParams := func(reply *http.Response) url.Values {
		r, err := reply.Location()
		require.NoError(t, err)
		require.Equal(t, redirect, r.Scheme+"://"+r.Host+r.Path)
		require.NotEmpty(t, r.Query().Get("code"))
		return url.Values{"grant_type": {"authorization_code"}, "code": {r.Query().Get("code")}, "code_verifier": {verifier}, "client_id": {app.ClientID}, "redirect_uri": {redirect}}
	}
	subject := func(reply *http.Response) string {
		b, _ := form(tenant+"/token", tokenParams(reply), 200)
		var token struct {
			Access   string `json:"access_token"`
			Identity string `json:"id_token"`
		}
		require.NoError(t, json.Unmarshal(b, &token))
		issued := jwt.MapClaims{}
		_, _, err := jwt.NewParser().ParseUnverified(token.Identity, issued)
		require.NoError(t, err)
		require.Equal(t, []any{"Synthetic"}, issued["urn:clavex:enterprise-saml:attr:given"])
		u, _ := send("GET", tenant+"/userinfo", token.Access, "", nil, 200)
		var result struct{ Sub string }
		require.NoError(t, json.Unmarshal(u, &result))
		return result.Sub
	}
	login(403)
	providerPath := management + "/" + registered.ID
	raw := postJSON("POST", providerPath+"/enrollments", adminJWT, map[string]string{"user_id": local.ID.String()}, 201)
	var enrollment struct {
		ID, Challenge string
		StartURL      string `json:"start_url"`
	}
	require.NoError(t, json.Unmarshal(raw, &enrollment))
	_, start := form(enrollment.StartURL, url.Values{"challenge": {enrollment.Challenge}}, 303)
	_, replay := authenticate(start, 204)
	form(registered.ACS, replay, 403)
	postJSON("POST", providerPath+"/enrollments/"+enrollment.ID+"/decision", adminJWT, map[string]bool{"approve": true}, 204)
	res, _ := login(302)
	require.Equal(t, local.ID.String(), subject(res))
	pending, _ := login(302)
	list, _ := send("GET", providerPath+"/enrollments", adminJWT, "", nil, 200)
	var bindings struct{ Bindings []struct{ ID string } }
	require.NoError(t, json.Unmarshal(list, &bindings))
	require.Len(t, bindings.Bindings, 1)
	postJSON("POST", providerPath+"/bindings/"+bindings.Bindings[0].ID+"/revoke", adminJWT, nil, 204)
	form(tenant+"/token", tokenParams(pending), 400)
	login(403)
	newUpstream := func(name string) {
		t.Helper()
		postJSON("POST", kc+"/admin/realms/"+realm+"/users", kcToken.Access, map[string]any{
			"username": name, "email": name + "@example.test", "firstName": "Synthetic", "lastName": "Fixture", "enabled": true,
			"credentials": []map[string]any{{"type": "password", "value": "fixture-owned-password", "temporary": false}},
		}, 201)
	}
	const localPassword = "fixture-authorized-local-password"
	require.NoError(t, repository.NewUserRepository(pool).SetPassword(ctx, local.ID, localPassword))
	newUpstream("fid07-link")
	upstreamUser = "fid07-link"
	browser.Jar, err = cookiejar.New(nil)
	require.NoError(t, err)
	form(tenant+"/account/login", url.Values{"email": {local.Email}, "password": {localPassword}}, 302)
	linkPage, _ := form(tenant+"/account/federation/enterprise-saml:"+registered.ID+"/link", url.Values{"password": {localPassword}}, 200)
	startPath, linkForm := enterpriseHTMLForm(t, linkPage, "")
	linkLaunch, err := url.Parse(startPath)
	require.NoError(t, err)
	startAt, _ := url.Parse(base)
	_, linkedStart := form(startAt.ResolveReference(linkLaunch).String(), linkForm, 303)
	confirmReply, _ := authenticate(linkedStart, 303)
	confirmURL, err := confirmReply.Location()
	require.NoError(t, err)
	form(confirmURL.String(), nil, 303)
	linkLogin, _ := login(302)
	require.Equal(t, local.ID.String(), subject(linkLogin))

	settings["identity_policy"] = "jit"
	spec["expected_revision"] = registered.Revision
	changed := postJSON("PUT", providerPath, adminJWT, spec, 200)
	require.NoError(t, json.Unmarshal(changed, &registered))
	newUpstream("fid07-jit")
	upstreamUser = "fid07-jit"
	browser.Jar, err = cookiejar.New(nil)
	require.NoError(t, err)
	firstLogin, _ := login(302)
	created := subject(firstLogin)
	require.NotEqual(t, local.ID.String(), created)
	nextLogin, _ := login(302)
	require.Equal(t, created, subject(nextLogin))
	var createdAccounts int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=$1 AND email LIKE '%@federated.invalid'`, org.ID).Scan(&createdAccounts))
	require.Equal(t, 1, createdAccounts)

	// A signed plaintext assertion is accepted only after the tenant explicitly
	// changes the encryption policy. Both response and assertion still sign.
	rawClients, _ := send("GET", kc+"/admin/realms/"+realm+"/clients?clientId="+url.QueryEscape(registered.Entity), kcToken.Access, "", nil, 200)
	var kcClients []struct{ ID string }
	require.NoError(t, json.Unmarshal(rawClients, &kcClients))
	require.Len(t, kcClients, 1)
	kcClient["attributes"].(map[string]string)["saml.encrypt"] = "false"
	postJSON("PUT", kc+"/admin/realms/"+realm+"/clients/"+kcClients[0].ID, kcToken.Access, kcClient, 204)
	spec["expected_revision"], spec["require_encryption"] = registered.Revision, false
	changed = postJSON("PUT", providerPath, adminJWT, spec, 200)
	require.NoError(t, json.Unmarshal(changed, &registered))
	expectsEncryption = false
	plainLogin, _ := login(302)
	require.Equal(t, created, subject(plainLogin))

	keyPending, _ := login(302)
	require.NoError(t, keys.TransitionFederationCredential(ctx, &org.ID, dec.ID, "revoked"))
	form(tenant+"/token", tokenParams(keyPending), 400)
	send("GET", registered.Entity, "", "", nil, 503)

	postJSON("POST", providerPath+"/disable", adminJWT, map[string]int64{"expected_revision": registered.Revision}, 204)
	send("GET", registered.Entity, "", "", nil, 404)

}

func enterpriseHTMLForm(t *testing.T, raw []byte, id string) (string, url.Values) {
	t.Helper()
	root, err := html.Parse(bytes.NewReader(raw))
	require.NoError(t, err)
	attr := func(n *html.Node, key string) string {
		for _, v := range n.Attr {
			if v.Key == key {
				return v.Val
			}
		}
		return ""
	}
	var find func(*html.Node) *html.Node
	find = func(n *html.Node) *html.Node {
		if n.Type == html.ElementNode && n.Data == "form" && (id == "" || attr(n, "id") == id) {
			return n
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			if item := find(ch); item != nil {
				return item
			}
		}
		return nil
	}
	form := find(root)
	require.NotNil(t, form, "form %q is missing", id)
	values := url.Values{}
	var read func(*html.Node)
	read = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "input" && attr(n, "type") == "hidden" && attr(n, "name") != "" {
			values.Add(attr(n, "name"), attr(n, "value"))
		}
		for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
			read(ch)
		}
	}
	read(form)
	return attr(form, "action"), values
}

type enterpriseFixtureReplay struct{}

func (enterpriseFixtureReplay) Claim(context.Context, string, string, string, string, time.Time) error {
	return nil
}
