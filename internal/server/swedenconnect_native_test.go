package server

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/handler"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
	"regexp"
	"slices"
)

const (
	swedenTestAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	swedenTestProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	swedenTestMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	swedenTestIssuer    = "https://synthetic-idp.example.test/idp"
	swedenTestContext   = "urn:example:synthetic-context"
)

type swedenTestKey struct {
	key               *rsa.PrivateKey
	der               []byte
	keyPath, certPath string
}

func newSwedenTestKey(t *testing.T, dir, name string, usage x509.KeyUsage, server bool) swedenTestKey {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := x509.Certificate{SerialNumber: big.NewInt(31), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(14 * 24 * time.Hour),
		KeyUsage: usage}
	if server {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &private.PublicKey, private)
	require.NoError(t, err)
	k := swedenTestKey{key: private, der: der, keyPath: filepath.Join(dir, name+".key"), certPath: filepath.Join(dir, name+".crt")}
	require.NoError(t, os.WriteFile(k.keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)}), 0600))
	require.NoError(t, os.WriteFile(k.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	return k
}

func (k swedenTestKey) signed(t *testing.T, root *etree.Element) []byte {
	t.Helper()
	s, err := dsig.NewSigningContext(k.key, [][]byte{k.der})
	require.NoError(t, err)
	s.IdAttribute = "ID"
	s.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	require.NoError(t, s.SetSignatureMethod(dsig.RSASHA256SignatureMethod))
	signed, err := s.SignEnveloped(root)
	require.NoError(t, err)
	doc := etree.NewDocument()
	doc.SetRoot(signed)
	raw, err := doc.WriteToBytes()
	require.NoError(t, err)
	return raw
}

func TestSwedenConnectNative(t *testing.T) {
	binary, dsn, cache := os.Getenv("SWEDENCONNECT_NATIVE_TEST_BINARY"), os.Getenv("SWEDENCONNECT_NATIVE_TEST_DSN"), os.Getenv("SWEDENCONNECT_NATIVE_TEST_REDIS")
	if binary == "" || dsn == "" || cache == "" {
		t.Skip("exact native binary and owned PostgreSQL/Redis required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	dbConfig, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", dbConfig.ConnConfig.Host)
	require.Equal(t, "clavex_sweden_owned", dbConfig.ConnConfig.Database)
	require.True(t, strings.HasPrefix(cache, "127.0.0.1:"))
	dbConfig.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, dbConfig)
	require.NoError(t, err)
	defer pool.Close()
	var version int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, "SELECT version,dirty FROM public.schema_migrations").Scan(&version, &dirty))
	require.GreaterOrEqual(t, version, 204)
	require.False(t, dirty)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Synthetic Sweden application", "sweden-"+strings.ToLower(rand.Text()[:12]), nil)
	require.NoError(t, err)
	user, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "synthetic@example.test", nil, nil)
	require.NoError(t, err)
	reply := "https://synthetic-rp.example.test/cb"
	app, _, err := repository.NewClientRepository(pool).Create(ctx, org.ID, "", "Owned synthetic RP", []string{reply}, []string{reply}, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, "UPDATE identity.oidc_clients SET require_pkce=true, scopes=ARRAY['openid']::text[] WHERE client_id=$1", app.ClientID)
	require.NoError(t, err)
	dir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())
	base := "https://" + addr
	entity := base + "/swedenconnect/metadata"
	acs := base + "/swedenconnect/callback"
	web := newSwedenTestKey(t, dir, "web", x509.KeyUsageDigitalSignature, true)
	op := newSwedenTestKey(t, dir, "op", x509.KeyUsageDigitalSignature, false)
	anchor := newSwedenTestKey(t, dir, "anchor", x509.KeyUsageDigitalSignature, false)
	idp := newSwedenTestKey(t, dir, "idp", x509.KeyUsageDigitalSignature, false)
	sign := newSwedenTestKey(t, dir, "sp-sign", x509.KeyUsageDigitalSignature, false)
	enc := newSwedenTestKey(t, dir, "sp-enc", x509.KeyUsageKeyEncipherment, false)
	previous := newSwedenTestKey(t, dir, "sp-previous", x509.KeyUsageKeyEncipherment, false)
	next := newSwedenTestKey(t, dir, "sp-next", x509.KeyUsageDigitalSignature, false)
	feed := filepath.Join(dir, "feed.xml")
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(fmt.Sprintf(`<md:EntitiesDescriptor xmlns:md="%s" ID="_feed" validUntil="%s"><md:EntityDescriptor entityID="%s"><md:IDPSSODescriptor protocolSupportEnumeration="%s"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://synthetic-idp.example.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor></md:EntitiesDescriptor>`, swedenTestMetadata, time.Now().Add(10*time.Minute).UTC().Format(time.RFC3339), swedenTestIssuer, swedenTestProtocol, base64.StdEncoding.EncodeToString(idp.der))))
	require.NoError(t, os.WriteFile(feed, anchor.signed(t, doc.Root()), 0600))
	thumb := sha256.Sum256(anchor.der)
	swedenFile := filepath.Join(dir, "sweden.json")
	integration := handler.SwedenConnectConfig{TenantID: org.ID.String(), ClientID: app.ClientID, EntityID: entity, ExternalBase: base,
		SigningKeyFile: sign.keyPath, SigningCertFile: sign.certPath, EncryptionKeyFile: enc.keyPath, EncryptionCertFile: enc.certPath,
		NextSigningCertFile: next.certPath, PreviousEncryptionCertFile: previous.certPath, PreviousEncryptionKeyFile: previous.keyPath,
		PreviousEncryptionRetireAt: time.Now().Add(30 * time.Minute),
		FeedFile:                   feed, AnchorFile: anchor.certPath, AnchorSHA256: hex.EncodeToString(thumb[:]), IdP: swedenTestIssuer,
		AuthnContext: swedenTestContext, EnrolledNameID: "synthetic-pseudonym", EnrolledUserID: user.ID.String(),
		UI: &swedenconnect.MetadataUI{Organization: "Synthetic", OrganizationDisplayName: "Synthetic", OrganizationURL: base,
			DisplayNameSV: "Syntetisk", DescriptionSV: "Lokalt test", LogoURL: base + "/fixture-logo", LogoWidth: 64, LogoHeight: 64,
			TechnicalEmail: "qa@example.test", SupportEmail: "qa@example.test"},
	}
	data, err := json.Marshal(integration)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(swedenFile, data, 0600))
	adminSecret := rand.Text() + rand.Text()
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg := map[string]any{"http": map[string]any{"addr": addr, "base_domain": "127.0.0.1", "tls_cert_file": web.certPath, "tls_key_file": web.keyPath},
		"database": map[string]any{"mode": "external", "dsn": dsn}, "redis": map[string]any{"addr": cache},
		"auth":            map[string]any{"admin_secret": adminSecret, "key_encryption_key": base64.RawURLEncoding.EncodeToString(kek[:]), "signing_key_file": op.keyPath, "issuer_base": base},
		"usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	data, err = json.Marshal(cfg)
	require.NoError(t, err)
	file := filepath.Join(dir, "server.json")
	require.NoError(t, os.WriteFile(file, data, 0600))
	cmd := exec.CommandContext(ctx, binary, "-config", file)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CLAVEX_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false", "CLAVEX_SWEDENCONNECT_CONFIG_FILE="+swedenFile)
	logfile, err := os.OpenFile(filepath.Join(swedenLogDirectory(dir), "sweden-"+rand.Text()+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer logfile.Close()
	cmd.Stdout, cmd.Stderr = logfile, logfile
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	cert, err := x509.ParseCertificate(web.der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	discovery := base + "/" + org.Slug + "/.well-known/openid-configuration"
	require.Eventually(t, func() bool {
		resp, err := client.Get(discovery)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}, 20*time.Second, 200*time.Millisecond)
	meta, err := client.Get(entity)
	require.NoError(t, err)
	require.Equal(t, 200, meta.StatusCode)
	metadata, err := io.ReadAll(meta.Body)
	meta.Body.Close()
	require.NoError(t, err)
	require.Contains(t, string(metadata), acs)
	require.Contains(t, string(metadata), base64.StdEncoding.EncodeToString(sign.der))
	require.Contains(t, string(metadata), base64.StdEncoding.EncodeToString(next.der))
	require.Contains(t, string(metadata), base64.StdEncoding.EncodeToString(enc.der))
	require.NotContains(t, string(metadata), base64.StdEncoding.EncodeToString(previous.der))
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	begin := url.Values{"response_type": {"code"}, "client_id": {app.ClientID}, "redirect_uri": {reply}, "scope": {"openid"},
		"state": {"owned-application-state"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}}
	res, err := client.Get(base + "/" + org.Slug + "/authorize?" + begin.Encode())
	require.NoError(t, err)
	res.Body.Close()
	require.Equal(t, http.StatusFound, res.StatusCode)
	cookies := res.Cookies()
	require.Len(t, cookies, 1)
	require.True(t, cookies[0].Secure && cookies[0].HttpOnly && cookies[0].SameSite == http.SameSiteNoneMode && cookies[0].Domain == "")

	redirect, err := res.Location()
	require.NoError(t, err)
	require.Equal(t, "synthetic-idp.example.test", redirect.Host)
	responseEncryptionKey := previous.key
	requestVerificationKey := &sign.key.PublicKey
	makeNamedForm := func(t *testing.T, redirect *url.URL, name string) url.Values {
		t.Helper()
		require.Equal(t, "synthetic-idp.example.test", redirect.Host)
		query := redirect.Query()
		signed, _, ok := strings.Cut(redirect.RawQuery, "&Signature=")
		require.True(t, ok)
		digest := sha256.Sum256([]byte(signed))
		sig, err := base64.StdEncoding.DecodeString(query.Get("Signature"))
		require.NoError(t, err)
		require.NoError(t, rsa.VerifyPKCS1v15(requestVerificationKey, crypto.SHA256, digest[:], sig))
		wire, err := base64.StdEncoding.DecodeString(query.Get("SAMLRequest"))
		require.NoError(t, err)
		decompress := flate.NewReader(strings.NewReader(string(wire)))
		request, err := io.ReadAll(decompress)
		decompress.Close()
		require.NoError(t, err)
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(request))
		root := doc.Root()
		requestID := root.SelectAttrValue("ID", "")
		require.NotEmpty(t, requestID)
		require.Equal(t, acs, root.SelectAttrValue("AssertionConsumerServiceURL", ""))
		require.Equal(t, entity, root.FindElement("./Issuer").Text())
		now := time.Now().UTC().Truncate(time.Second)
		ts := func(t time.Time) string { return t.Format(time.RFC3339) }
		doc = etree.NewDocument()
		require.NoError(t, doc.ReadFromString(fmt.Sprintf(`<s:Assertion xmlns:s="%s" ID="_%s" IssueInstant="%s" Version="2.0"><s:Issuer>%s</s:Issuer><s:Subject><s:NameID Format="%s">%s</s:NameID><s:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><s:SubjectConfirmationData Recipient="%s" InResponseTo="%s" NotOnOrAfter="%s"/></s:SubjectConfirmation></s:Subject><s:Conditions NotBefore="%s" NotOnOrAfter="%s"><s:AudienceRestriction><s:Audience>%s</s:Audience></s:AudienceRestriction></s:Conditions><s:AuthnStatement AuthnInstant="%s"><s:AuthnContext><s:AuthnContextClassRef>%s</s:AuthnContextClassRef></s:AuthnContext></s:AuthnStatement><s:AttributeStatement><s:Attribute Name="urn:example:synthetic"><s:AttributeValue>synthetic</s:AttributeValue></s:Attribute></s:AttributeStatement></s:Assertion>`, swedenTestAssertion, rand.Text(), ts(now), swedenTestIssuer, swedenconnect.PersistentNameID, name, acs, requestID, ts(now.Add(time.Minute)), ts(now), ts(now.Add(time.Minute)), entity, ts(now), swedenTestContext)))
		raw, err := doc.WriteToBytes()
		require.NoError(t, err)
		secret := make([]byte, 16)
		_, err = rand.Read(secret)
		require.NoError(t, err)
		encrypted, err := xmlenc.AES128CBC.Encrypt(secret, raw, nil)
		require.NoError(t, err)
		encrypted.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
		wrapped, err := rsa.EncryptOAEP(crypto.SHA1.New(), rand.Reader, &responseEncryptionKey.PublicKey, secret, nil)
		require.NoError(t, err)
		ki := encrypted.CreateElement("ds:KeyInfo")
		ki.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
		key := ki.CreateElement("xenc:EncryptedKey")
		key.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p")
		key.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(wrapped))
		doc = etree.NewDocument()
		require.NoError(t, doc.ReadFromString(fmt.Sprintf(`<p:Response xmlns:p="%s" xmlns:s="%s" Version="2.0" ID="_%s" IssueInstant="%s" InResponseTo="%s" Destination="%s"><s:Issuer>%s</s:Issuer><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status><s:EncryptedAssertion/></p:Response>`, swedenTestProtocol, swedenTestAssertion, rand.Text(), ts(now), requestID, acs, swedenTestIssuer)))
		doc.Root().FindElement("./EncryptedAssertion").AddChild(encrypted)
		form := url.Values{"RelayState": {query.Get("RelayState")}, "SAMLResponse": {base64.StdEncoding.EncodeToString(idp.signed(t, doc.Root()))}}
		return form
	}
	makeForm := func(t *testing.T, redirect *url.URL) url.Values {
		return makeNamedForm(t, redirect, "synthetic-pseudonym")
	}
	form := makeForm(t, redirect)

	// Check strict binding on the owned fixture before the legitimate callback.
	anonymous := *client
	anonymous.Jar = nil
	missing, err := anonymous.PostForm(acs, form)
	require.NoError(t, err)
	missing.Body.Close()
	require.Equal(t, 400, missing.StatusCode)
	duplicate := url.Values{"RelayState": {form.Get("RelayState")}, "SAMLResponse": {form.Get("SAMLResponse"), form.Get("SAMLResponse")}}
	ambiguous, err := client.PostForm(acs, duplicate)
	require.NoError(t, err)
	ambiguous.Body.Close()
	require.Equal(t, 400, ambiguous.StatusCode)
	// The owned browser POST carries only the transaction-scoped cookie.
	res, err = client.PostForm(acs, form)
	require.NoError(t, err)
	res.Body.Close()
	require.Equal(t, 302, res.StatusCode)
	rp, err := res.Location()
	require.NoError(t, err)
	require.Equal(t, "synthetic-rp.example.test", rp.Host)
	require.True(t, rp.Query().Get("code") != "", "missing application authorization code")
	require.Equal(t, "owned-application-state", rp.Query().Get("state"))
	replayURL, err := url.Parse(acs)
	require.NoError(t, err)
	jar.SetCookies(replayURL, cookies)
	replayed, err := client.PostForm(acs, form)
	require.NoError(t, err)
	replayed.Body.Close()
	require.Equal(t, 400, replayed.StatusCode)
	require.Empty(t, replayed.Header.Get("Location"))
	token := url.Values{"grant_type": {"authorization_code"}, "client_id": {app.ClientID}, "redirect_uri": {reply},
		"code": {rp.Query().Get("code")}, "code_verifier": {verifier}}
	res, err = client.PostForm(base+"/"+org.Slug+"/token", token)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, 200, res.StatusCode)
	var result struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	require.NoError(t, json.NewDecoder(res.Body).Decode(&result))
	require.True(t, result.Access != "" && result.ID != "", "missing application tokens")
	req, err := http.NewRequest(http.MethodGet, base+"/"+org.Slug+"/userinfo", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+result.Access)
	identity, err := client.Do(req)
	require.NoError(t, err)
	defer identity.Body.Close()
	require.Equal(t, 200, identity.StatusCode)
	var who struct {
		Sub string `json:"sub"`
	}
	require.NoError(t, json.NewDecoder(identity.Body).Decode(&who))
	require.Equal(t, user.ID.String(), who.Sub)
	t.Run("Chromium cross-site ACS", func(t *testing.T) {
		python := os.Getenv("SWEDENCONNECT_BROWSER_PYTHON")
		if python == "" {
			t.Skip("owned Playwright python environment required")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		child := exec.CommandContext(ctx, python, "testdata/sweden_browser.py")
		stdin, err := child.StdinPipe()
		require.NoError(t, err)
		stdout, err := child.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, child.Start())
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		send, retrieve := json.NewEncoder(stdin), json.NewDecoder(stdout)
		pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		require.NoError(t, send.Encode(map[string]string{"start": base + "/" + org.Slug + "/authorize?" + begin.Encode(),
			"acs": acs, "state": begin.Get("state"), "tls_pin": base64.StdEncoding.EncodeToString(pin[:])}))
		var authn struct {
			Request      string
			FixtureError string `json:"fixture_error"`
		}
		require.NoError(t, retrieve.Decode(&authn))
		require.True(t, authn.Request != "", "browser initiation did not reach owned IdP: %s", authn.FixtureError)
		loc, err := url.Parse(authn.Request)
		require.NoError(t, err)
		browserForm := makeForm(t, loc)
		require.NoError(t, send.Encode(map[string]string{"response": browserForm.Get("SAMLResponse"), "state": browserForm.Get("RelayState")}))
		var result struct {
			CrossSite       bool `json:"cross_site"`
			Application     bool
			PostStatus      int    `json:"post_status"`
			OriginApproved  bool   `json:"origin_approved"`
			CrossSiteHeader bool   `json:"cross_site_header"`
			FixtureError    string `json:"fixture_error"`
		}
		require.NoError(t, retrieve.Decode(&result))
		require.True(t, result.CrossSite && result.Application, "browser ACS or original application continuation failed: status=%d origin=%t fetch_site=%t %s", result.PostStatus, result.OriginApproved, result.CrossSiteHeader, result.FixtureError)
		require.NoError(t, stdin.Close())
		require.NoError(t, child.Wait())
	})

	t.Run("registered RP confirmed local logout", func(t *testing.T) {
		rdb := redis.NewClient(&redis.Options{Addr: cache})
		defer rdb.Close()
		store := session.NewStore(rdb)
		row := &session.SSOSession{ID: rand.Text(), UserID: user.ID.String(), OrgID: org.ID.String(), OrgSlug: org.Slug,
			AuthTime: time.Now().Unix(), CreatedAt: time.Now()}
		require.NoError(t, store.SaveSSOSession(ctx, row))
		root, err := url.Parse(base)
		require.NoError(t, err)
		jar.SetCookies(root, []*http.Cookie{{Name: "clavex_sso", Value: row.ID, Path: "/", Secure: true}})
		logout := base + "/" + org.Slug + "/logout"
		params := url.Values{"client_id": {app.ClientID}, "post_logout_redirect_uri": {reply}, "state": {"owned-logout"}}
		pre, err := client.Get(logout + "?" + params.Encode())
		require.NoError(t, err)
		html, err := io.ReadAll(pre.Body)
		pre.Body.Close()
		require.NoError(t, err)
		require.Equal(t, 200, pre.StatusCode)
		value := regexp.MustCompile(`name="confirmation" value="([A-Z2-7]+)"`).FindSubmatch(html)
		require.Len(t, value, 2, "missing logout confirmation")
		sessionBeforeConfirm, err := store.GetSSOSession(ctx, row.ID)
		require.NoError(t, err)
		require.NotNil(t, sessionBeforeConfirm)
		params.Set("confirmation", string(value[1]))
		confirm, err := http.NewRequest(http.MethodPost, logout, strings.NewReader(params.Encode()))
		require.NoError(t, err)
		confirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		confirm.Header.Set("Origin", base)
		done, err := client.Do(confirm)
		require.NoError(t, err)
		done.Body.Close()
		require.Equal(t, 302, done.StatusCode)
		destination, err := done.Location()
		require.NoError(t, err)
		require.Equal(t, "owned-logout", destination.Query().Get("state"))
		sessionAfterConfirm, err := store.GetSSOSession(ctx, row.ID)
		require.NoError(t, err)
		require.Nil(t, sessionAfterConfirm)
	})

	t.Run("two replicas SQL authority and enrollment", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		replica := listener.Addr().String()
		require.NoError(t, listener.Close())
		cfg["http"].(map[string]any)["addr"] = replica
		sqlLink := newSwedenTestLink(t, net.JoinHostPort(dbConfig.ConnConfig.Host, fmt.Sprint(dbConfig.ConnConfig.Port)))
		redisLink := newSwedenTestLink(t, cache)
		replicaDSN, err := url.Parse(dsn)
		require.NoError(t, err)
		replicaDSN.Host = sqlLink.Addr().String()
		cfg["database"].(map[string]any)["dsn"] = replicaDSN.String()
		cfg["redis"].(map[string]any)["addr"] = redisLink.Addr().String()
		raw, err := json.Marshal(cfg)
		require.NoError(t, err)
		secondFile := filepath.Join(dir, "replica.json")
		require.NoError(t, os.WriteFile(secondFile, raw, 0600))
		newReplica := func() *exec.Cmd {
			child := exec.CommandContext(ctx, binary, "-config", secondFile)
			child.Env = cmd.Env
			child.Stdout, child.Stderr = logfile, logfile
			require.NoError(t, child.Start())
			return child
		}
		replicaCommand := newReplica()
		defer func() { _ = replicaCommand.Process.Kill(); _ = replicaCommand.Wait() }()
		otherClient := *client
		otherClient.Transport = &swedenTestReplica{target: replica, base: client.Transport}
		require.Eventually(t, func() bool {
			resp, err := otherClient.Get(discovery)
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		}, 20*time.Second, 200*time.Millisecond)
		administrator, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "admin-fixture@example.test", nil, nil)
		require.NoError(t, err)
		auth := func(orgID string) string {
			claims := middleware.Claims{OrgID: orgID, IsAdmin: true, RegisteredClaims: jwt.RegisteredClaims{
				Subject: administrator.ID.String(), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			}}
			bearer, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(adminSecret))
			require.NoError(t, err)
			return bearer
		}
		root := base + "/api/v1/organizations/" + org.ID.String() + "/identity-providers/sweden-connect"
		adminWith := func(browser *http.Client, actor, method, path string, input any, want int) map[string]any {
			raw, err := json.Marshal(input)
			require.NoError(t, err)
			req, err := http.NewRequest(method, root+path, bytes.NewReader(raw))
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+actor)
			req.Header.Set("Content-Type", "application/json")
			res, err := browser.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			payload, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			require.Equal(t, want, res.StatusCode, "admin operation %s %s", method, path)
			var result map[string]any
			if len(payload) > 0 && want < 300 {
				require.NoError(t, json.Unmarshal(payload, &result))
			}
			return result
		}
		admin := func(browser *http.Client, method, path string, input any, want int) map[string]any {
			return adminWith(browser, auth(org.ID.String()), method, path, input, want)
		}
		adminWith(client, auth(uuid.NewString()), "GET", "/config", nil, 403)
		preview := admin(client, "POST", "/import?dry_run=true", nil, 200)
		require.Equal(t, hex.EncodeToString(thumb[:]), preview["configuration"].(map[string]any)["trust_pin"])
		require.Equal(t, user.ID.String(), preview["user_id"])
		admin(client, "POST", "/import", nil, 200)
		admin(&otherClient, "POST", "/import", nil, 200)
		admin(&otherClient, "POST", "/activate", map[string]any{"expected_revision": 1}, 200)
		admin(client, "POST", "/import", nil, 409)
		p := admin(client, "GET", "/config", nil, 200)
		require.Equal(t, true, p["sql_authority"])
		metadataRes, err := otherClient.Get(entity)
		require.NoError(t, err)
		body, err := io.ReadAll(metadataRes.Body)
		metadataRes.Body.Close()
		require.NoError(t, err)
		require.Equal(t, 200, metadataRes.StatusCode)
		require.Contains(t, string(body), "private-sector-sp")
		require.Contains(t, string(body), acs)
		require.Contains(t, string(body), base64.StdEncoding.EncodeToString(sign.der))
		require.Contains(t, string(body), base64.StdEncoding.EncodeToString(enc.der))

		config := p["configuration"].(map[string]any)
		oldRef := config["signing_ref"]
		config["signing_ref"] = config["encryption_ref"]
		update := map[string]any{"expected_revision": 1, "enabled": true, "configuration": config}
		admin(client, "PUT", "/config?validate=true", update, 422)
		config["signing_ref"] = oldRef
		config["ui"].(map[string]any)["DescriptionEN"] = "Updated synthetic description"
		admin(client, "PUT", "/config?validate=true", update, 200)
		wire, err := json.Marshal(update)
		require.NoError(t, err)
		type updateResult struct {
			status int
			err    error
		}
		writes := make(chan updateResult, 2)
		release := make(chan struct{})
		for _, replicaHTTP := range []*http.Client{client, &otherClient} {
			req, err := http.NewRequest("PUT", root+"/config", bytes.NewReader(wire))
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+auth(org.ID.String()))
			req.Header.Set("Content-Type", "application/json")
			go func() {
				<-release
				resp, err := replicaHTTP.Do(req)
				if err != nil {
					writes <- updateResult{err: err}
					return
				}
				resp.Body.Close()
				writes <- updateResult{status: resp.StatusCode}
			}()
		}
		close(release)
		var statuses []int
		for range 2 {
			write := <-writes
			require.NoError(t, write.err)
			statuses = append(statuses, write.status)
		}
		slices.Sort(statuses)
		require.Equal(t, []int{200, 409}, statuses)
		p = admin(&otherClient, "GET", "/config", nil, 200)
		require.Equal(t, float64(2), p["revision"])
		require.Equal(t, float64(1), p["security_epoch"])
		update["expected_revision"] = 2
		oldFeed, err := os.ReadFile(feed)
		require.NoError(t, err)
		// A failed refresh must keep the previously verified snapshot.
		require.NoError(t, os.WriteFile(feed, []byte("<invalid/>"), 0600))
		admin(&otherClient, "POST", "/refresh", map[string]any{"expected_revision": 2}, 422)
		badRefresh := admin(client, "GET", "/config", nil, 200)
		require.Equal(t, float64(2), badRefresh["revision"])
		require.Equal(t, p["metadata_valid_until"], badRefresh["metadata_valid_until"])
		doc := etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(oldFeed))
		feedRoot := doc.Root()
		feedRoot.RemoveChild(feedRoot.FindElement("./Signature"))
		feedRoot.CreateAttr("validUntil", time.Now().Add(11*time.Minute).UTC().Format(time.RFC3339))
		require.NoError(t, os.WriteFile(feed, anchor.signed(t, feedRoot), 0600))
		refresh := admin(&otherClient, "POST", "/refresh", map[string]any{"expected_revision": 2}, 200)
		require.Equal(t, float64(3), refresh["revision"])
		require.Equal(t, float64(2), refresh["metadata_revision"])
		require.Equal(t, float64(1), refresh["security_epoch"])

		start := func(t *testing.T, browser *http.Client, startURL string) *url.URL {
			t.Helper()
			res, err := browser.Get(startURL)
			require.NoError(t, err)
			res.Body.Close()
			require.Equal(t, 302, res.StatusCode)
			next, err := res.Location()
			require.NoError(t, err)
			return next
		}
		callback := func(t *testing.T, browser *http.Client, location *url.URL, name string, want int) *http.Response {
			t.Helper()
			res, err := browser.PostForm(acs, makeNamedForm(t, location, name))
			require.NoError(t, err)
			res.Body.Close()
			require.Equal(t, want, res.StatusCode)
			return res
		}
		redeem := func(t *testing.T, r *http.Response, want int) string {
			t.Helper()
			next, err := r.Location()
			require.NoError(t, err)
			token.Set("code", next.Query().Get("code"))
			res, err := otherClient.PostForm(base+"/"+org.Slug+"/token", token)
			require.NoError(t, err)
			defer res.Body.Close()
			require.Equal(t, want, res.StatusCode)
			if want != 200 {
				return ""
			}
			var tokens struct {
				Access string `json:"access_token"`
			}
			require.NoError(t, json.NewDecoder(res.Body).Decode(&tokens))
			require.NotEmpty(t, tokens.Access)
			return tokens.Access
		}
		startURL := base + "/" + org.Slug + "/authorize?" + begin.Encode()
		dynToken := redeem(t, callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302), 200)
		checkSubject := func(access, expected string) {
			req, err := http.NewRequest("GET", base+"/"+org.Slug+"/userinfo", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+access)
			res, err := client.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			require.Equal(t, 200, res.StatusCode)
			var current struct{ Sub string }
			require.NoError(t, json.NewDecoder(res.Body).Decode(&current))
			require.Equal(t, expected, current.Sub)
		}
		checkSubject(dynToken, user.ID.String())
		sqlLink.setBlocked(true)
		noDatabase, err := otherClient.Get(entity)
		require.NoError(t, err)
		noDatabase.Body.Close()
		require.Equal(t, 503, noDatabase.StatusCode)
		sqlLink.setBlocked(false)
		require.Eventually(t, func() bool {
			resp, err := otherClient.Get(entity)
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		}, 5*time.Second, 100*time.Millisecond)
		pendingResponse := start(t, client, startURL)
		redisLink.setBlocked(true)
		replayUnavailable, err := otherClient.PostForm(acs, makeForm(t, pendingResponse))
		require.NoError(t, err)
		replayUnavailable.Body.Close()
		require.Equal(t, 400, replayUnavailable.StatusCode)
		require.Empty(t, replayUnavailable.Header.Get("Location"))
		redisLink.setBlocked(false)
		require.Eventually(t, func() bool {
			resp, err := otherClient.Get(entity)
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		}, 5*time.Second, 100*time.Millisecond)
		callback(t, &otherClient, start(t, client, startURL), "new-fixture-subject", 403)

		secondUser, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "enrollment-fixture@example.test", nil, nil)
		require.NoError(t, err)
		newEnrollment := func() map[string]any {
			return admin(client, "POST", "/enrollments", map[string]any{"user_id": secondUser.ID}, 201)
		}
		beginEnrollment := func(e map[string]any) string {
			res, err := client.PostForm(e["start_url"].(string), url.Values{"challenge": {e["challenge"].(string)}})
			require.NoError(t, err)
			res.Body.Close()
			require.Equal(t, 303, res.StatusCode)
			next, err := res.Location()
			require.NoError(t, err)
			require.NotContains(t, next.String(), e["challenge"].(string))
			return next.String()
		}
		enrollment := newEnrollment()
		link := beginEnrollment(enrollment)
		res = callback(t, &otherClient, start(t, client, link), "new-fixture-subject", 204)
		require.Empty(t, res.Header.Get("Location"))
		again, err := client.Get(beginEnrollment(enrollment))
		require.NoError(t, err)
		again.Body.Close()
		require.Equal(t, 409, again.StatusCode)
		status := admin(&otherClient, "GET", "/enrollments", nil, 200)
		evidence := status["enrollments"].([]any)[0].(map[string]any)
		require.Equal(t, "verified", evidence["state"])
		require.NotEmpty(t, evidence["evidence_reference"])
		b, _ := json.Marshal(status)
		require.NotContains(t, string(b), "new-fixture-subject")
		decision := "/enrollments/" + enrollment["id"].(string) + "/decision"
		admin(&otherClient, "POST", decision, map[string]any{"approve": true}, 204)
		admin(client, "POST", decision, map[string]any{"approve": true}, 409)
		newToken := redeem(t, callback(t, &otherClient, start(t, client, startURL), "new-fixture-subject", 302), 200)
		checkSubject(newToken, secondUser.ID.String())

		expired := newEnrollment()
		_, err = pool.Exec(ctx, "UPDATE federated_identity_enrollments SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1", expired["id"])
		require.NoError(t, err)
		late, err := client.Get(beginEnrollment(expired))
		require.NoError(t, err)
		late.Body.Close()
		require.Equal(t, 409, late.StatusCode)

		issued := callback(t, &otherClient, start(t, client, startURL), "new-fixture-subject", 302)
		status = admin(client, "GET", "/enrollments", nil, 200)
		var revoked string
		for _, data := range status["bindings"].([]any) {
			binding := data.(map[string]any)
			if binding["user_id"] == secondUser.ID.String() {
				revoked = binding["id"].(string)
			}
		}
		require.NotEmpty(t, revoked)
		// Hold the same provider lock as an admin revocation while the
		// token exchange attempts its final issuance decision on replica B.
		revokeTx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer revokeTx.Rollback(context.Background())
		providerID, err := uuid.Parse(p["id"].(string))
		require.NoError(t, err)
		require.NoError(t, repository.LockFederationProvider(ctx, revokeTx, org.ID, providerID, app.ClientID, 1))
		next, err := issued.Location()
		require.NoError(t, err)
		token.Set("code", next.Query().Get("code"))
		type exchangeResult struct {
			code int
			err  error
		}
		exchanged := make(chan exchangeResult, 1)
		go func() {
			res, err := otherClient.PostForm(base+"/"+org.Slug+"/token", token)
			if err != nil {
				exchanged <- exchangeResult{err: err}
				return
			}
			res.Body.Close()
			exchanged <- exchangeResult{code: res.StatusCode}
		}()
		select {
		case <-exchanged:
			t.Fatal("token issuance completed before the provider lock was released")
		case <-time.After(100 * time.Millisecond):
		}
		_, err = revokeTx.Exec(ctx, "UPDATE federated_identity_bindings SET revoked_at=clock_timestamp(),revoked_by=$2 WHERE id=$1", revoked, administrator.ID)
		require.NoError(t, err)
		auditRepo := repository.NewFederatedIdentityRepository(pool)
		require.NoError(t, auditRepo.Audit(repository.WithQueryTransaction(ctx, pool, revokeTx), org.ID, administrator.ID, uuid.MustParse(revoked), "binding.revoked"))
		require.NoError(t, revokeTx.Commit(ctx))
		select {
		case outcome := <-exchanged:
			require.NoError(t, outcome.err)
			require.Equal(t, 400, outcome.code)
		case <-time.After(5 * time.Second):
			t.Fatal("token exchange did not finish after revocation committed")
		}
		admin(client, "POST", "/bindings/"+revoked+"/revoke", nil, 409)
		callback(t, &otherClient, start(t, client, startURL), "new-fixture-subject", 403)
		// Stop one process and prove that persisted revocation still governs
		// the newly started process with an unchanged legacy file.
		require.NoError(t, replicaCommand.Process.Kill())
		_ = replicaCommand.Wait()
		replicaCommand = newReplica()
		require.Eventually(t, func() bool {
			res, err := otherClient.Get(discovery)
			if err != nil {
				return false
			}
			res.Body.Close()
			return res.StatusCode == 200
		}, 20*time.Second, 200*time.Millisecond)
		callback(t, &otherClient, start(t, client, startURL), "new-fixture-subject", 403)
		// Replace the signer in an authenticated feed. A code and a correlated
		// login in flight under the removed signer must both be rejected.
		originalCode := callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302)
		oldRequest := start(t, client, startURL)
		replacementSigner := newSwedenTestKey(t, dir, "idp-replacement", x509.KeyUsageDigitalSignature, false)
		newFeed, err := os.ReadFile(feed)
		require.NoError(t, err)
		doc = etree.NewDocument()
		require.NoError(t, doc.ReadFromBytes(newFeed))
		feedRoot = doc.Root()
		signature := feedRoot.FindElement("./Signature")
		require.NotNil(t, signature)
		feedRoot.RemoveChild(signature)
		feedRoot.CreateAttr("validUntil", time.Now().Add(12*time.Minute).UTC().Format(time.RFC3339))
		signerCertificate := feedRoot.FindElement("./EntityDescriptor/IDPSSODescriptor/KeyDescriptor/KeyInfo/X509Data/X509Certificate")
		require.NotNil(t, signerCertificate)
		signerCertificate.SetText(base64.StdEncoding.EncodeToString(replacementSigner.der))
		require.NoError(t, os.WriteFile(feed, anchor.signed(t, feedRoot), 0600))
		newTrust := admin(client, "POST", "/refresh", map[string]any{"expected_revision": 3}, 200)
		require.Equal(t, float64(2), newTrust["security_epoch"])
		redeem(t, originalCode, 400)
		callback(t, &otherClient, oldRequest, "synthetic-pseudonym", 403)
		callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 400)
		inFlight := start(t, client, startURL)
		update["expected_revision"] = 4
		update["enabled"] = false
		admin(client, "PUT", "/config", update, 200)
		callback(t, &otherClient, inFlight, "synthetic-pseudonym", 404)
		disabled, err := otherClient.Get(startURL)
		require.NoError(t, err)
		disabled.Body.Close()
		require.Equal(t, 403, disabled.StatusCode)
		var auditCount int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_logs WHERE org_id=$1 AND action LIKE 'federation.%'", org.ID).Scan(&auditCount))
		require.GreaterOrEqual(t, auditCount, 9)

		t.Run("managed custody rotation and restart", func(t *testing.T) {
			// Restore the signed fixture trust and end legacy key overlap before
			// moving the two exact current keys into managed custody.
			restoreDoc := etree.NewDocument()
			require.NoError(t, restoreDoc.ReadFromBytes(oldFeed))
			restoreRoot := restoreDoc.Root()
			restoreSignature := restoreRoot.FindElement("./Signature")
			require.NotNil(t, restoreSignature)
			restoreRoot.RemoveChild(restoreSignature)
			restoreRoot.CreateAttr("validUntil", time.Now().Add(18*time.Minute).UTC().Format(time.RFC3339))
			require.NoError(t, os.WriteFile(feed, anchor.signed(t, restoreRoot), 0600))
			fields := admin(client, "GET", "/config", nil, 200)
			config := fields["configuration"].(map[string]any)
			delete(config, "next_signing_ref")
			delete(config, "previous_encryption_ref")
			delete(config, "previous_encryption_retire_at")
			fields = admin(client, "PUT", "/config", map[string]any{"expected_revision": fields["revision"], "enabled": true, "configuration": config}, 200)
			fields = admin(&otherClient, "POST", "/credentials/import-mounted", map[string]any{"expected_revision": fields["revision"]}, 200)
			after := fields["configuration"].(map[string]any)
			require.Equal(t, config["signing_sha256"], after["signing_sha256"])
			require.Equal(t, config["encryption_sha256"], after["encryption_sha256"])
			require.Equal(t, config["entity_id"], after["entity_id"])
			require.Equal(t, config["acs"], after["acs"])
			signingID := strings.TrimPrefix(after["signing_ref"].(string), "managed:")
			encryptionID := strings.TrimPrefix(after["encryption_ref"].(string), "managed:")
			var stored []byte
			require.NoError(t, pool.QueryRow(ctx, "SELECT key_enc FROM signing_keys WHERE id=$1", signingID).Scan(&stored))
			clearDER, err := x509.MarshalPKCS8PrivateKey(sign.key)
			require.NoError(t, err)
			require.False(t, bytes.Equal(clearDER, stored))
			require.NotContains(t, string(stored), string(clearDER))
			clear(clearDER)
			responseEncryptionKey = enc.key
			redeem(t, callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302), 200)

			// Restart a replica with the bootstrap-only file. Missing PEM
			// paths must not be consulted after the migrated references exist.
			require.NoError(t, replicaCommand.Process.Kill())
			_ = replicaCommand.Wait()
			integration.ManagedCredentialsOnly = true
			integration.SigningKeyFile, integration.EncryptionKeyFile = "/nonexistent-sign", "/nonexistent-enc"
			raw, err := json.Marshal(integration)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(swedenFile, raw, 0600))
			replicaCommand = newReplica()
			require.Eventually(t, func() bool {
				r, err := otherClient.Get(entity)
				if err != nil {
					return false
				}
				r.Body.Close()
				return r.StatusCode == 200
			}, 10*time.Second, 150*time.Millisecond)

			// A tenant key administrator generates a signing version through
			// the actual HTTP API. The repo's custody API additionally imports
			// a known encryption key to exercise both sides of the overlap.
			tenantRoot := base + "/api/v1/organizations/" + org.ID.String() + "/federation-credentials"
			platformRoot := base + "/api/v1/superadmin/federation-credentials"
			superadmin, err := jwt.NewWithClaims(jwt.SigningMethodHS256, middleware.Claims{OrgID: org.ID.String(), IsAdmin: true, IsSuperAdmin: true, RegisteredClaims: jwt.RegisteredClaims{
				Subject: administrator.ID.String(), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			}}).SignedString([]byte(adminSecret))
			require.NoError(t, err)
			keyActionAt := func(root, actor, method, path string, body any, want int) map[string]any {
				raw, err := json.Marshal(body)
				require.NoError(t, err)
				req, err := http.NewRequest(method, root+path, bytes.NewReader(raw))
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+actor)
				req.Header.Set("Content-Type", "application/json")
				res, err := otherClient.Do(req)
				require.NoError(t, err)
				defer res.Body.Close()
				require.Equal(t, want, res.StatusCode)
				var result map[string]any
				if want == 201 {
					require.NoError(t, json.NewDecoder(res.Body).Decode(&result))
				}
				return result
			}
			keyAction := func(method, path string, body any, want int) map[string]any {
				return keyActionAt(tenantRoot, auth(org.ID.String()), method, path, body, want)
			}
			keyActionAt(platformRoot, auth(org.ID.String()), "POST", "", map[string]any{"purpose": "saml-request-signing"}, 403)
			crossTenantRoot := base + "/api/v1/organizations/" + uuid.NewString() + "/federation-credentials"
			keyActionAt(crossTenantRoot, auth(org.ID.String()), "GET", "", nil, 403)
			generated := keyAction("POST", "", map[string]any{"purpose": "saml-request-signing"}, 201)
			shared := keyActionAt(platformRoot, superadmin, "POST", "", map[string]any{"purpose": "saml-request-signing"}, 201)
			r := repository.NewSigningKeyRepository(pool)
			providerID := uuid.MustParse(fields["id"].(string))
			sharedID := uuid.MustParse(shared["id"].(string))
			_, err = r.ResolveFederationCredential(ctx, org.ID, providerID, sharedID, repository.SAMLRequestSigning)
			require.ErrorIs(t, err, pgx.ErrNoRows)
			keyActionAt(platformRoot, superadmin, "PUT", "/"+sharedID.String()+"/grant", map[string]any{"provider_id": providerID, "allowed": true}, 204)
			_, err = r.ResolveFederationCredential(ctx, org.ID, providerID, sharedID, repository.SAMLRequestSigning)
			require.NoError(t, err)
			_, err = r.ResolveFederationCredential(ctx, uuid.New(), providerID, sharedID, repository.SAMLRequestSigning)
			require.ErrorIs(t, err, pgx.ErrNoRows)
			keyActionAt(platformRoot, superadmin, "PUT", "/"+sharedID.String()+"/grant", map[string]any{"provider_id": providerID, "allowed": false}, 204)
			_, err = r.ResolveFederationCredential(ctx, org.ID, providerID, sharedID, repository.SAMLRequestSigning)
			require.ErrorIs(t, err, pgx.ErrNoRows)
			fields = admin(client, "GET", "/config", nil, 200)
			require.NotContains(t, generated, "encrypted_pkcs8")
			require.NotContains(t, generated, "key_enc")
			replacement := newSwedenTestKey(t, dir, "managed-future-enc", x509.KeyUsageKeyEncipherment, false)
			envelope := clavexcrypto.NewEncryptorFromKey(kek)
			newDER, err := x509.MarshalPKCS8PrivateKey(replacement.key)
			require.NoError(t, err)
			wrapped, err := envelope.EncryptBytes(newDER)
			clear(newDER)
			require.NoError(t, err)
			next := keyAction("POST", "", map[string]any{"purpose": "saml-decryption", "certificate_der": replacement.der, "encrypted_pkcs8": wrapped}, 201)
			require.Equal(t, "imported", next["source"])

			signReq := map[string]any{"expected_revision": fields["revision"], "purpose": "saml-request-signing", "credential_id": generated["id"]}
			fields = admin(client, "POST", "/credentials/stage", signReq, 200)
			meta, err := otherClient.Get(entity)
			require.NoError(t, err)
			xml, err := io.ReadAll(meta.Body)
			meta.Body.Close()
			require.NoError(t, err)
			require.Contains(t, string(xml), generated["certificate_der"].(string))
			require.Contains(t, string(xml), base64.StdEncoding.EncodeToString(sign.der))
			signReq["expected_revision"] = fields["revision"]
			admin(client, "POST", "/credentials/activate", signReq, 409)

			encReq := map[string]any{"expected_revision": fields["revision"], "purpose": "saml-decryption", "credential_id": generated["id"]}
			admin(client, "POST", "/credentials/stage", encReq, 409)
			encReq["credential_id"] = next["id"]
			fields = admin(client, "POST", "/credentials/stage", encReq, 200)
			oldRequest := start(t, client, startURL)
			encReq["expected_revision"], encReq["overlap_seconds"], encReq["federation_accepted"] = fields["revision"], 3600, true
			fields = admin(client, "POST", "/credentials/activate", encReq, 200)
			redeem(t, callback(t, &otherClient, oldRequest, "synthetic-pseudonym", 302), 200)

			// Order a real redemption on B after a concurrent emergency
			// revocation in PostgreSQL. Revoke under the credential lock
			// without an epoch bump to prove the key fence independently.
			issued := callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302)
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(context.Background())
			_, err = tx.Exec(ctx, "UPDATE signing_keys SET federation_state='revoked' WHERE id=$1", encryptionID)
			require.NoError(t, err)
			redirect, err := issued.Location()
			require.NoError(t, err)
			token.Set("code", redirect.Query().Get("code"))
			done := make(chan int, 1)
			go func() {
				r, err := otherClient.PostForm(base+"/"+org.Slug+"/token", token)
				if err != nil {
					done <- 0
					return
				}
				r.Body.Close()
				done <- r.StatusCode
			}()
			select {
			case <-done:
				t.Fatal("token decision completed before revocation committed")
			case <-time.After(100 * time.Millisecond):
			}
			require.NoError(t, tx.Commit(ctx))
			select {
			case status := <-done:
				require.Equal(t, 400, status)
			case <-time.After(5 * time.Second):
				t.Fatal("redemption did not complete")
			}
			callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 400)
			responseEncryptionKey = replacement.key
			redeem(t, callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302), 200)
			oldSignedRequest := start(t, client, startURL)
			signReq["expected_revision"], signReq["overlap_seconds"], signReq["federation_accepted"] = fields["revision"], 3600, true
			fields = admin(client, "POST", "/credentials/activate", signReq, 200)
			redeem(t, callback(t, &otherClient, oldSignedRequest, "synthetic-pseudonym", 302), 200)
			publicDER, err := base64.StdEncoding.DecodeString(generated["certificate_der"].(string))
			require.NoError(t, err)
			publicCert, err := x509.ParseCertificate(publicDER)
			require.NoError(t, err)
			requestVerificationKey = publicCert.PublicKey.(*rsa.PublicKey)
			redeem(t, callback(t, &otherClient, start(t, client, startURL), "synthetic-pseudonym", 302), 200)
			t.Run("opt-in JIT across replicas", func(t *testing.T) {
				const subject = "new-jit-pseudonym"
				callback(t, &otherClient, start(t, client, startURL), subject, 403)
				conf := fields["configuration"].(map[string]any)
				beforeEnable := start(t, client, startURL)
				conf["identity_policy"] = "jit"
				fields = admin(client, "PUT", "/config", map[string]any{"expected_revision": fields["revision"], "enabled": true, "configuration": conf}, 200)
				callback(t, &otherClient, beforeEnable, subject, 403)

				first, second := makeNamedForm(t, start(t, client, startURL), subject), makeNamedForm(t, start(t, &otherClient, startURL), subject)
				type callbackResult struct {
					response *http.Response
					err      error
				}
				results := make(chan callbackResult, 2)
				ready := make(chan struct{})
				post := func(browser *http.Client, form url.Values) {
					<-ready
					r, err := browser.PostForm(acs, form)
					results <- callbackResult{response: r, err: err}
				}
				go post(&otherClient, first)
				go post(client, second)
				close(ready)
				var accessTokens []string
				for range 2 {
					result := <-results
					require.NoError(t, result.err)
					result.response.Body.Close()
					require.Equal(t, 302, result.response.StatusCode)
					accessTokens = append(accessTokens, redeem(t, result.response, 200))
				}
				var jitUser, jitBinding uuid.UUID
				require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM users WHERE org_id=$1
					AND email LIKE '%@federated.invalid' AND is_active AND NOT is_email_verified
					AND NOT EXISTS (SELECT 1 FROM user_roles WHERE user_id=users.id)
					AND (SELECT count(*) FROM users WHERE org_id=$1 AND email LIKE '%@federated.invalid')=1`, org.ID).Scan(&jitUser))
				require.NoError(t, pool.QueryRow(ctx, `SELECT id FROM federated_identity_bindings WHERE org_id=$1 AND user_id=$2`, org.ID, jitUser).Scan(&jitBinding))
				for _, access := range accessTokens {
					checkSubject(access, jitUser.String())
				}
				var auditCount int
				require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE org_id=$1
					AND action='federation.binding.provisioned' AND resource_id=$2`, org.ID, jitBinding.String()).Scan(&auditCount))
				require.Equal(t, 1, auditCount)
				issued := callback(t, &otherClient, start(t, client, startURL), subject, 302)
				admin(client, "POST", "/bindings/"+jitBinding.String()+"/revoke", nil, 204)
				redeem(t, issued, 400)
				callback(t, &otherClient, start(t, client, startURL), subject, 403)
				checkSubject(redeem(t, callback(t, client, start(t, &otherClient, startURL), "synthetic-pseudonym", 302), 200), user.ID.String())

				conf["identity_policy"] = "binding-only"
				fields = admin(client, "PUT", "/config", map[string]any{"expected_revision": fields["revision"], "enabled": true, "configuration": conf}, 200)
				callback(t, &otherClient, start(t, client, startURL), "different-unknown-subject", 403)
			})

			keyAction("POST", "/"+next["id"].(string)+"/state", map[string]any{"state": "revoked"}, 204)
			meta, err = otherClient.Get(entity)
			require.NoError(t, err)
			meta.Body.Close()
			require.Equal(t, 503, meta.StatusCode)
		})
	})

}

func swedenLogDirectory(fallback string) string {
	if dir := os.Getenv("SWEDENCONNECT_NATIVE_TEST_LOGS"); dir != "" {
		return dir
	}
	return fallback
}

// swedenTestReplica emulates a gateway dispatching the same public host to a
// second process. Only local TLS traffic to the owned listener is redirected.
type swedenTestReplica struct {
	target string
	base   http.RoundTripper
}

func (r *swedenTestReplica) RoundTrip(original *http.Request) (*http.Response, error) {
	req := original.Clone(original.Context())
	req.Host = original.URL.Host
	req.URL.Host = r.target
	return r.base.RoundTrip(req)
}

// swedenTestLink forwards owned fixture traffic and can drop both open and new
// connections to isolate a dependency failure to one process.
type swedenTestLink struct {
	net.Listener
	mu      sync.Mutex
	active  map[net.Conn]struct{}
	blocked bool
}

func newSwedenTestLink(t *testing.T, target string) *swedenTestLink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &swedenTestLink{Listener: ln, active: make(map[net.Conn]struct{})}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			if p.blocked {
				conn.Close()
				p.mu.Unlock()
				continue
			}
			p.active[conn] = struct{}{}
			p.mu.Unlock()
			go p.forward(conn, target)
		}
	}()
	t.Cleanup(func() { p.setBlocked(true); ln.Close() })
	return p
}

func (p *swedenTestLink) forward(conn net.Conn, target string) {
	defer func() { conn.Close(); p.mu.Lock(); delete(p.active, conn); p.mu.Unlock() }()
	upstream, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(upstream, conn); upstream.Close(); close(done) }()
	_, _ = io.Copy(conn, upstream)
	conn.Close()
	<-done
}

func (p *swedenTestLink) setBlocked(active bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blocked = active
	if active {
		for conn := range p.active {
			conn.Close()
		}
	}
}
