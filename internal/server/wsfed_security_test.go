package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

// This fixture owns all users, sessions, RPs, keys and HTTP listeners. It never
// follows a reply URL or exports assertions, cookies or signing material.
func TestSECWSFedMountedIsolation(t *testing.T) {
	dsn, addr := os.Getenv("SEC_WSFED_DSN"), os.Getenv("SEC_WSFED_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("owned SEC-WSFED or REL-01 PostgreSQL and Redis required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	expectedSchema := 195
	require.Equal(t, "127.0.0.1", pc.ConnConfig.Host, "refuse remote database")
	if pc.ConnConfig.Database == "clavex_wsfed_sec03_225" {
		require.Equal(t, "127.0.0.1:16379", addr, "dedicated loopback Redis required")
		require.Equal(t, uint16(15543), pc.ConnConfig.Port)
		expectedSchema = 225
	} else if strings.HasPrefix(pc.ConnConfig.Database, "clavex_rel01_") {
		expectedSchema = 216
	} else {
		require.True(t, strings.HasPrefix(pc.ConnConfig.Database, "clavex_wsfed_"), "refuse non-owned database")
	}
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var version int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty))
	require.Equal(t, expectedSchema, version)
	require.False(t, dirty)
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(ctx).Err())
	orgs := repository.NewOrgRepository(pool)
	users := repository.NewUserRepository(pool)
	rps := repository.NewWSFedRepository(pool)
	store := session.NewStore(rdb)
	a, err := orgs.Create(ctx, "Owned WS-Fed A", "wsfed-a-"+uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := orgs.Create(ctx, "Owned WS-Fed B", "wsfed-b-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{a.ID, b.ID})
	})
	ua, err := users.Create(ctx, a.ID, "owned-a@example.invalid", nil, nil)
	require.NoError(t, err)
	ub, err := users.Create(ctx, b.ID, "owned-b@example.invalid", nil, nil)
	require.NoError(t, err)
	reply := "https://rp.example.invalid/callback?binding=one"
	alternate := "https://rp.example.invalid/alternate"
	rp, err := rps.Create(ctx, repository.CreateWSFedRPParams{OrgID: a.ID, Name: "Owned RP", Realm: "urn:owned:wsfed:a", WreplyURIs: []string{reply, alternate}})
	require.NoError(t, err)
	_, err = rps.Create(ctx, repository.CreateWSFedRPParams{OrgID: b.ID, Name: "Foreign RP", Realm: "urn:owned:wsfed:b", WreplyURIs: []string{"https://other.example.invalid/callback"}})
	require.NoError(t, err)
	inactive, err := rps.Create(ctx, repository.CreateWSFedRPParams{OrgID: a.ID, Name: "Inactive RP", Realm: "urn:owned:wsfed:inactive", WreplyURIs: []string{reply}})
	require.NoError(t, err)
	require.NoError(t, rps.SetActive(ctx, a.ID, inactive.ID, false))
	_, err = rps.Create(ctx, repository.CreateWSFedRPParams{OrgID: a.ID, Name: "No reply RP", Realm: "urn:owned:wsfed:empty", WreplyURIs: []string{}})
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "owned-key.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(keyFile)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = "owned-wsfed-admin-secret-at-least-32-characters"
	cfg.Auth.IssuerBase = "https://issuer.example.invalid"
	srv := newServer(cfg, pool, rdb, keys, func() license.State {
		return license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(time.Hour)}
	})
	t.Cleanup(func() { repository.SetDispatcher(nil) })
	app := httptest.NewServer(srv.echo)
	t.Cleanup(app.Close)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(method, slug string, q url.Values, s *session.SSOSession) (int, string, http.Header) {
		t.Helper()
		path := app.URL + "/" + slug + "/wsfed"
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader(q.Encode())
		} else {
			path += "?" + q.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, method, path, body)
		require.NoError(t, err)
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if s != nil {
			if s.OrgID == "" {
				// A missing tenant is rejected at save. Also verify denial of a
				// legacy unbound record already present before the upgrade.
				require.ErrorContains(t, store.SaveSSOSession(ctx, s), "missing browser session authority")
				raw, err := json.Marshal(s)
				require.NoError(t, err)
				require.NoError(t, rdb.Set(ctx, "clavex:sso:"+s.ID, raw, time.Minute).Err())
			} else {
				require.NoError(t, store.SaveSSOSession(ctx, s))
			}
			t.Cleanup(func() { _ = store.DeleteSSOSession(context.Background(), s.ID) })
			req.AddCookie(&http.Cookie{Name: "clavex_sso", Value: s.ID})
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		require.NoError(t, err)
		return res.StatusCode, string(raw), res.Header
	}
	good := func() *session.SSOSession {
		return &session.SSOSession{ID: uuid.NewString(), OrgID: a.ID.String(), OrgSlug: a.Slug, UserID: ua.ID.String(), AuthTime: time.Now().Unix(), CreatedAt: time.Now()}
	}
	query := func(realm, dest string) url.Values {
		return url.Values{"wa": {"wsignin1.0"}, "wtrealm": {realm}, "wreply": {dest}}
	}
	// Positive first, using the unchanged real signer and registered target.
	var assertion string
	for _, method := range []string{"GET", "POST"} {
		t.Run("authorized "+method, func(t *testing.T) {
			code, body, h := call(method, a.Slug, query(rp.Realm, reply), good())
			require.Equal(t, 200, code)
			require.Contains(t, h.Get("Cache-Control"), "no-store")
			n, err := html.Parse(strings.NewReader(body))
			require.NoError(t, err)
			var action, result string
			var walk func(*html.Node)
			walk = func(n *html.Node) {
				if n.Type == html.ElementNode {
					if n.Data == "form" {
						for _, a := range n.Attr {
							if a.Key == "action" {
								action = a.Val
							}
						}
					}
					if n.Data == "input" {
						var name, val string
						for _, a := range n.Attr {
							if a.Key == "name" {
								name = a.Val
							}
							if a.Key == "value" {
								val = a.Val
							}
						}
						if name == "wresult" {
							result = val
						}
					}
				}
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
			}
			walk(n)
			require.Equal(t, reply, action)
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(result))
			el := doc.FindElement(".//Assertion")
			require.NotNil(t, el)
			require.Equal(t, cfg.HTTP.IssuerURLFromBase(cfg.Auth.IssuerBase, a.Slug), el.SelectAttrValue("Issuer", ""))
			require.Equal(t, rp.Realm, el.FindElement(".//Audience").Text())
			require.Equal(t, ua.Email, el.FindElement(".//NameIdentifier").Text())
			require.NotNil(t, el.FindElement(".//Signature"))
			cert, err := repository.NewSAMLRepository(pool).GetActiveIDPCert(ctx, a.ID)
			require.NoError(t, err)
			ns, err := etreeutils.NSBuildParentContext(el)
			require.NoError(t, err)
			detached, err := etreeutils.NSDetatch(ns, el)
			require.NoError(t, err)
			validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert.Cert}})
			validator.IdAttribute = "AssertionID"
			_, err = validator.Validate(detached)
			require.NoError(t, err, "final mounted RSTR canonical signature")
			if shared, container := os.Getenv("WSFED_XMLSEC_SHARED"), os.Getenv("WSFED_XMLSEC_CONTAINER"); shared != "" && strings.HasPrefix(container, "clavex-closure-") {
				dir, err := os.MkdirTemp(shared, "mounted-")
				require.NoError(t, err)
				defer os.RemoveAll(dir)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Cert.Raw}), 0600))
				require.NoError(t, os.WriteFile(filepath.Join(dir, "rstr.xml"), []byte(result), 0600))
				inside := "/fixtures/" + filepath.Base(dir)
				cmd := exec.Command("docker", "exec", container, "xmlsec1", "--verify", "--pubkey-cert-pem", inside+"/cert.pem", "--id-attr:AssertionID", "Assertion", "--enabled-reference-uris", "same-doc", inside+"/rstr.xml")
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "independent final RSTR verification: %s", out)
			}

			// Keep only in process memory; assessment below never exports raw XML.
			start := strings.Index(result, "<saml:Assertion")
			end := strings.Index(result, "</saml:Assertion>") + len("</saml:Assertion>")
			require.Greater(t, end, start)
			assertion = result[start:end]
		})
	}
	t.Run("default and alternate endpoints", func(t *testing.T) {
		for _, dest := range []string{"", alternate} {
			code, body, _ := call("GET", a.Slug, query(rp.Realm, dest), good())
			require.Equal(t, 200, code)
			require.Contains(t, body, "wresult")
		}
	})
	t.Run("independent cryptographic assessment", func(t *testing.T) {
		cert, err := repository.NewSAMLRepository(pool).GetActiveIDPCert(ctx, a.ID)
		require.NoError(t, err)
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromString(assertion))
		root := doc.Root()
		// Preserve inherited namespace context when detaching the signed root.
		ns, err := etreeutils.NSBuildParentContext(root)
		require.NoError(t, err)
		detached, err := etreeutils.NSDetatch(ns, root)
		require.NoError(t, err)
		validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert.Cert}})
		validator.IdAttribute = "AssertionID"
		_, verificationErr := validator.Validate(detached)
		require.NoError(t, verificationErr, "canonical XMLDSig must verify; raw RSA is insufficient")
		if out := os.Getenv("SEC_WSFED_CRYPTO_RESULT"); out != "" {
			data, _ := json.MarshalIndent(map[string]any{"local_issuance": "PASS", "xml_signature_validity": "PASS", "canonical_signed_info_verifies": true, "external_rp_acceptance": "NOT_TESTED"}, "", "  ")
			require.NoError(t, os.WriteFile(out, data, 0600))
		}
	})
	for _, tc := range []struct {
		name        string
		mutate      func(*session.SSOSession)
		realm, dest string
		want        int
	}{
		{name: "foreign session", mutate: func(s *session.SSOSession) { s.OrgID = b.ID.String(); s.OrgSlug = b.Slug; s.UserID = ub.ID.String() }, want: 401},
		{name: "foreign user with local session fields", mutate: func(s *session.SSOSession) { s.UserID = ub.ID.String() }, want: 401},
		{name: "wrong slug", mutate: func(s *session.SSOSession) { s.OrgSlug = b.Slug }, want: 401},
		{name: "missing tenant", mutate: func(s *session.SSOSession) { s.OrgID = "" }, want: 401},
		{name: "malformed user", mutate: func(s *session.SSOSession) { s.UserID = "invalid" }, want: 401},
		{name: "unknown user", mutate: func(s *session.SSOSession) { s.UserID = uuid.NewString() }, want: 401},
		{name: "isolated OIDC session", mutate: func(s *session.SSOSession) { s.ClientID = "owned-isolated-client" }, want: 401},
		{name: "foreign RP", realm: "urn:owned:wsfed:b", want: 403},
		{name: "inactive RP", realm: inactive.Realm, want: 403},
		{name: "unknown RP", realm: "urn:owned:wsfed:unknown", want: 403},
		{name: "empty reply registry", realm: "urn:owned:wsfed:empty", want: 403},
		{name: "wrong host", dest: "https://other.example.invalid/callback?binding=one", want: 403},
		{name: "wrong port", dest: "https://rp.example.invalid:8443/callback?binding=one", want: 403},
		{name: "wrong scheme", dest: "http://rp.example.invalid/callback?binding=one", want: 403},
		{name: "path prefix", dest: alternate + "/additional", want: 403},
		{name: "path case", dest: "https://rp.example.invalid/ALTERNATE", want: 403},
		{name: "query variation", dest: reply + "&extra=one", want: 403},
		{name: "fragment", dest: reply + "#section", want: 403},
		{name: "malformed URL", dest: "https://%broken", want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := good()
			if tc.mutate != nil {
				tc.mutate(s)
			}
			realm, dest := tc.realm, tc.dest
			if realm == "" {
				realm = rp.Realm
			}
			if dest == "" {
				dest = reply
			}
			for _, method := range []string{"GET", "POST"} {
				code, body, h := call(method, a.Slug, query(realm, dest), s)
				require.Equal(t, tc.want, code)
				require.NotContains(t, body, "wresult")
				require.NotContains(t, body, ua.Email)
				require.NotContains(t, body, ub.Email)
				require.Empty(t, h.Get("Location"))
				stored, err := store.GetSSOSession(ctx, s.ID)
				require.NoError(t, err)
				if s.OrgID == "" {
					require.Nil(t, stored)
					raw, err := rdb.Get(ctx, "clavex:sso:"+s.ID).Bytes()
					require.NoError(t, err)
					expected, err := json.Marshal(s)
					require.NoError(t, err)
					require.JSONEq(t, string(expected), string(raw))
				} else {
					require.NotNil(t, stored)
				}
			}
		})
	}
	t.Run("inactive user", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE users SET is_active=false WHERE id=$1`, ua.ID)
		require.NoError(t, err)
		defer pool.Exec(ctx, `UPDATE users SET is_active=true WHERE id=$1`, ua.ID)
		code, body, h := call("GET", a.Slug, query(rp.Realm, reply), good())
		require.Equal(t, 401, code)
		require.NotContains(t, body, "wresult")
		require.Empty(t, h.Get("Location"))
	})
	t.Run("missing and invalid cookie", func(t *testing.T) {
		code, body, h := call("GET", a.Slug, query(rp.Realm, reply), nil)
		require.Equal(t, 302, code)
		require.True(t, strings.HasPrefix(h.Get("Location"), cfg.HTTP.IssuerURLFromBase(cfg.Auth.IssuerBase, a.Slug)+"/auth?"))
		require.NotContains(t, body, "wresult")
		req, err := http.NewRequestWithContext(ctx, "GET", app.URL+"/"+a.Slug+"/wsfed?"+query(rp.Realm, reply).Encode(), nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "clavex_sso", Value: uuid.NewString()})
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		require.Equal(t, 401, res.StatusCode)
		require.Empty(t, res.Header.Get("Location"))
	})
	t.Run("expired Redis session", func(t *testing.T) {
		s := good()
		require.NoError(t, store.SaveSSOSession(ctx, s))
		require.NoError(t, rdb.Expire(ctx, "clavex:sso:"+s.ID, -time.Second).Err())
		req, err := http.NewRequestWithContext(ctx, "GET", app.URL+"/"+a.Slug+"/wsfed?"+query(rp.Realm, reply).Encode(), nil)
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "clavex_sso", Value: s.ID})
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		require.Equal(t, 401, res.StatusCode)
		require.Empty(t, res.Header.Get("Location"))
		body, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		require.NotContains(t, string(body), "wresult")
	})
	t.Run("metadata continuity", func(t *testing.T) {
		res, err := client.Get(app.URL + "/" + a.Slug + "/wsfed/metadata")
		require.NoError(t, err)
		defer res.Body.Close()
		require.Equal(t, 200, res.StatusCode)
	})
	t.Run("logout redirect and session safety", func(t *testing.T) {
		s := good()
		q := url.Values{"wa": {"wsignout1.0"}, "wtrealm": {rp.Realm}, "wreply": {alternate + "/additional"}}
		code, body, h := call("GET", a.Slug, q, s)
		require.Equal(t, 403, code)
		require.Empty(t, h.Get("Location"))
		require.NotContains(t, body, "wresult")
		stored, err := store.GetSSOSession(ctx, s.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		foreign := good()
		foreign.OrgID = b.ID.String()
		foreign.OrgSlug = b.Slug
		foreign.UserID = ub.ID.String()
		q.Set("wreply", reply)
		code, _, h = call("GET", a.Slug, q, foreign)
		require.Equal(t, 401, code)
		require.Empty(t, h.Get("Location"))
		stored, err = store.GetSSOSession(ctx, foreign.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		code, _, h = call("GET", a.Slug, q, s)
		require.Equal(t, 302, code)
		require.Equal(t, reply, h.Get("Location"))
		stored, err = store.GetSSOSession(ctx, s.ID)
		require.NoError(t, err)
		require.Nil(t, stored)
		require.Contains(t, h.Get("Set-Cookie"), "Max-Age=0")
		code, _, h = call("GET", a.Slug, url.Values{"wa": {"wsignout1.0"}}, good())
		require.Equal(t, 200, code)
		require.Empty(t, h.Get("Location"))
	})
	// Representative records survive all request negatives; no registry rewrite.
	reread, err := rps.GetByID(ctx, a.ID, rp.ID)
	require.NoError(t, err)
	require.Equal(t, []string{reply, alternate}, reread.WreplyURIs)
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id=ANY($1)`, []uuid.UUID{a.ID, b.ID}).Scan(&count))
	require.Equal(t, 2, count)
}
