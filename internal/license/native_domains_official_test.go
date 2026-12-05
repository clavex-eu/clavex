package license

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Actual UDP DNS inside an owned loopback lab; native processes use an isolated
// resolv.conf supplied by their disposable container. No host/customer DNS edits.
type r53DNS struct {
	mu        sync.RWMutex
	bad       map[string]bool
	calls     map[string]int
	blockHost string
	entered   chan struct{}
	release   chan struct{}
}

func startR53DNS(t *testing.T) *r53DNS {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.2:53")
	require.NoError(t, err, "owned DNS socket must be available; no host resolver modification")
	d := &r53DNS{bad: map[string]bool{}, calls: map[string]int{}}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			packet := append([]byte(nil), buf[:n]...)
			go func() {
				var parser dnsmessage.Parser
				header, err := parser.Start(packet)
				if err != nil {
					return
				}
				q, err := parser.Question()
				if err != nil {
					return
				}
				host := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
				d.mu.Lock()
				d.calls[host]++
				bad := d.bad[host]
				block := host == d.blockHost
				entered, release := d.entered, d.release
				d.mu.Unlock()
				if block && release != nil {
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
				}
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RecursionAvailable: true})
				_ = b.StartQuestions()
				_ = b.Question(q)
				if !strings.HasSuffix(host, ".r5c3.invalid") {
					return
				}
				_ = b.StartAnswers()
				target := "edge.r5c3.invalid."
				if bad {
					target = "other.r5c3.invalid."
				}
				name, _ := dnsmessage.NewName(target)
				_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 0}, dnsmessage.CNAMEResource{CNAME: name})
				if q.Type == dnsmessage.TypeA {
					_ = b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 0}, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
				}
				if q.Type == dnsmessage.TypeAAAA {
					_ = b.AAAAResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 0}, dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}})
				}
				out, err := b.Finish()
				if err == nil {
					_, _ = conn.WriteTo(out, addr)
				}
			}()
		}
	}()
	return d
}
func (d *r53DNS) mismatch(host string, bad bool) { d.mu.Lock(); d.bad[host] = bad; d.mu.Unlock() }
func r53Cert(t *testing.T, host string) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	require.NoError(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
}
func TestR53NativeOfficialDomains(t *testing.T) {
	binary, redis, root := os.Getenv("R3_SERVER_BINARY"), os.Getenv("R3_REDIS_ADDR"), os.Getenv("R3_ARTIFACT_DIR") //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
	if binary == "" || redis == "" || root == "" || os.Getenv("R53_DNS_ADDR") == "" {
		t.Skip("owned native/DNS/SQL/Redis laboratory required")
	}
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	dns := startR53DNS(t)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "R53 owned native", "r53-"+uuid.NewString(), nil)
	require.NoError(t, err)
	foreign, err := orgs.Create(ctx, "R53 foreign owned", "r53-foreign-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{org.ID, foreign.ID})
	})
	_, err = pool.Exec(ctx, `UPDATE installation SET license_token=NULL,first_violation_at=NULL WHERE id=1`)
	require.NoError(t, err)
	dir, err := os.MkdirTemp(root, "official-domains-")
	require.NoError(t, err)
	h := &r41Lab{owner: t, pool: pool, dir: dir, binary: binary, redis: redis, fixtures: map[string]string{}, client: &http.Client{Timeout: 10 * time.Second}}
	write := func(name string, b []byte) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		require.NoError(t, err)
		defer f.Close()
		_, err = f.Write(b)
		require.NoError(t, err)
	}
	fixtureDir := os.Getenv("R53_FIXTURE_DIR")
	var installation string
	require.NoError(t, pool.QueryRow(ctx, `SELECT installation_uuid::text FROM installation WHERE id=1`).Scan(&installation))
	provenance := map[string]any{}
	pub, err := parsePublicKey(licensePublicKeyPEM)
	require.NoError(t, err)
	if fixtureDir != "" {
		for _, name := range []string{"L1", "L2", "L3", "L4"} {
			raw, err := os.ReadFile(filepath.Join(fixtureDir, name+".jwt"))
			require.NoError(t, err, "protected official fixture required")
			token := strings.TrimSpace(string(raw))
			lic, err := ParseLicenseToken(token)
			require.NoError(t, err, "unchanged fixed-key production verifier")
			require.True(t, verifyIndependentFixture(pub, token), "independent ECDSA verification")
			if name != "L4" {
				require.Equal(t, installation, lic.InstallationID)
			} else {
				require.NotEqual(t, installation, lic.InstallationID)
			}
			tier := "business"
			if name == "L2" {
				tier = "enterprise"
			}
			require.Equal(t, tier, lic.Tier)
			require.Equal(t, 9999, lic.OrgLimit)
			claimsBytes, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
			require.NoError(t, err)
			var c struct {
				Iat int64  `json:"iat"`
				Nbf int64  `json:"nbf"`
				Exp int64  `json:"exp"`
				Iss string `json:"iss"`
			}
			require.NoError(t, json.Unmarshal(claimsBytes, &c))
			require.Equal(t, "https://license.clavex.eu", c.Iss)
			require.Equal(t, c.Iat, c.Nbf)
			require.Equal(t, int64(240), c.Exp-c.Iat)
			require.Greater(t, time.Until(lic.ExpiresAt), 150*time.Second)
			sum := sha256.Sum256([]byte(token))
			provenance[name] = map[string]any{"sha256": hex.EncodeToString(sum[:]), "tier": tier, "iat": c.Iat, "nbf": c.Nbf, "exp": c.Exp}
			h.fixtures[name] = token
		}
	}
	secretBytes := make([]byte, 32)
	_, err = rand.Read(secretBytes)
	require.NoError(t, err)
	secret := hex.EncodeToString(secretBytes)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	write("oidc.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	old := "owned-untrusted-file"
	if fixtureDir != "" {
		old = h.fixtures["L1"]
	}
	write("old-licence.jwt", []byte(old))
	kek := make([]byte, 32)
	_, err = rand.Read(kek)
	require.NoError(t, err)
	mint := func(orgID string, super bool) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		claims, _ := json.Marshal(map[string]any{"sub": uuid.NewString(), "org_id": orgID, "is_admin": true, "is_super_admin": super, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
		input := header + "." + base64.RawURLEncoding.EncodeToString(claims)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	h.admin = mint(org.ID.String(), true)
	foreignCred := mint(foreign.ID.String(), false)
	cfg := map[string]any{"database": map[string]any{"mode": "external", "dsn": os.Getenv("R3_TEST_DSN")}, "redis": map[string]any{"addr": redis}, "auth": map[string]any{"admin_secret": secret, "signing_key_file": filepath.Join(dir, "oidc.pem"), "key_encryption_key": base64.RawURLEncoding.EncodeToString(kek)}, "license": map[string]any{"key_file": filepath.Join(dir, "old-licence.jwt"), "enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	raw, _ := json.Marshal(cfg)
	write("base-config.json", raw)
	repo := repository.NewCustomDomainRepository(pool)
	legacyPending, err := repo.Create(ctx, org.ID, "legacy-pending.r5c3.invalid")
	require.NoError(t, err)
	initialEntered := make(chan struct{}, 4)
	initialRelease := make(chan struct{})
	var initialOnce sync.Once
	releaseInitial := func() { initialOnce.Do(func() { close(initialRelease) }) }
	t.Cleanup(releaseInitial)
	dns.mu.Lock()
	dns.blockHost = legacyPending.Domain
	dns.entered = initialEntered
	dns.release = initialRelease
	dns.mu.Unlock()
	start := time.Now()
	a := h.start(t, 301)
	b := h.start(t, 302)
	path := "/api/v1/organizations/" + org.ID.String() + "/custom-domains"
	call := func(p *r41Process, method, suffix string, body any, credential, fallback, host string) (int, map[string]any) {
		t.Helper()
		data, _ := json.Marshal(body)
		req, err := http.NewRequest(method, p.base+path+suffix, strings.NewReader(string(data)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		if fallback != "" {
			req.Header.Set("X-Clavex-Confirm-Fallback", fallback)
		}
		if host != "" {
			req.Host = host
		}
		res, err := h.client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err = io.ReadAll(io.LimitReader(res.Body, 1<<20))
		require.NoError(t, err)
		result := map[string]any{}
		_ = json.Unmarshal(data, &result)
		return res.StatusCode, result
	}
	create := func(p *r41Process, host string, want int) string {
		code, body := call(p, "POST", "", map[string]string{"domain": host}, h.admin, "", "")
		require.Equal(t, want, code)
		id, _ := body["id"].(string)
		return id
	}
	verify := func(p *r41Process, id string, want int) {
		code, _ := call(p, "POST", "/"+id+"/verify", map[string]string{}, h.admin, "", "")
		require.Equal(t, want, code)
	}
	users := repository.NewUserRepository(pool)
	user, err := users.Create(ctx, org.ID, "qa@example.invalid", nil, nil)
	require.NoError(t, err)
	pwBytes := make([]byte, 24)
	_, err = rand.Read(pwBytes)
	require.NoError(t, err)
	password := hex.EncodeToString(pwBytes)
	require.NoError(t, users.SetPassword(ctx, user.ID, password))
	role, err := users.CreateRole(ctx, org.ID, "admin", nil)
	require.NoError(t, err)
	require.NoError(t, users.AssignRole(ctx, user.ID, role.ID))
	select {
	case <-initialEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("initial worker DNS observation")
	}
	releaseInitial()
	dns.mu.Lock()
	dns.blockHost = ""
	dns.mu.Unlock()
	for _, p := range []*r41Process{a, b} {
		_, s := h.request(t, p, "GET", nil, h.admin)
		require.False(t, s.HasBusinessEntitlement())
		create(p, "community.r5c3.invalid", 402)
		verify(p, legacyPending.ID.String(), 402)
	}
	results := map[string]any{"runtime": "6971af45114027442c83fbf925e6412e558b4201", "official_fixtures": provenance, "native_DNS": "actual isolated UDP DNS and unchanged net resolver", "community": "PASS", "external_acme": "NOT_RUN", "routing_boundary": "native Host HTTP and scoped API/SQL binding; independent middleware context tests; no root-Host issuer rewrite claimed"}
	defer func() {
		data, _ := json.MarshalIndent(results, "", "  ")
		_ = os.WriteFile(filepath.Join(root, "r53-native-result.json"), data, 0600)
	}()
	if fixtureDir == "" {
		t.Log("Community native DNS preparation passed; no official fixture requested")
		return
	}
	code, s := h.upload(t, a, "L1")
	require.Equal(t, 200, code)
	require.True(t, s.HasBusinessEntitlement())
	require.True(t, h.stored(t) == h.fixtures["L1"])
	b.stop()
	b = h.start(t, 303)
	_, s = h.request(t, b, "GET", nil, h.admin)
	require.True(t, s.HasBusinessEntitlement())
	activeHost := "active.r5c3.invalid"
	active := create(a, activeHost, 201)
	verify(a, active, 200)
	extra := create(b, "extra.r5c3.invalid", 201)
	verify(b, extra, 200)
	pending := ""
	failed := create(a, "failed.r5c3.invalid", 201)
	dns.mismatch("failed.r5c3.invalid", true)
	status, failedBody := call(a, "POST", "/"+failed+"/verify", map[string]string{}, h.admin, "", "")
	require.Equal(t, 200, status)
	require.Equal(t, "failed", failedBody["status"])
	failedRow, err := repo.GetForOrg(ctx, uuid.MustParse(failed), org.ID)
	require.NoError(t, err)
	require.Equal(t, "failed", failedRow.Status)
	dns.mismatch("failed.r5c3.invalid", false)
	code, _ = call(a, "POST", "", map[string]string{"domain": "foreign.r5c3.invalid"}, foreignCred, "", "")
	require.Equal(t, 403, code)
	cert, key := r53Cert(t, activeHost)
	tlsBody := map[string]string{"cert_pem": cert, "key_pem": key}
	code, _ = call(a, "PUT", "/"+active+"/certificate", tlsBody, h.admin, "", "")
	require.Equal(t, 200, code)
	code, s = h.upload(t, a, "L2")
	require.Equal(t, 200, code)
	require.Equal(t, "enterprise", s.Tier)
	b.stop()
	b = h.start(t, 304)
	_, s = h.request(t, b, "GET", nil, h.admin)
	require.Equal(t, "enterprise", s.Tier)
	before := h.stored(t)
	code, _ = h.upload(t, a, "L4")
	require.NotEqual(t, 200, code)
	require.True(t, h.stored(t) == before)
	results["business_enterprise_binding"] = "PASS"
	b.stop()
	pending = create(a, "pending.r5c3.invalid", 201)
	require.True(t, time.Since(start) < 150*time.Second, "clear test must precede root worker second tick")
	// A DNS proof is held before final activation admission. A separate create
	// has already passed admission and is held at its SQL INSERT.
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseDNS := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseDNS)
	dns.mu.Lock()
	dns.blockHost = "pending.r5c3.invalid"
	dns.entered = entered
	dns.release = release
	dns.mu.Unlock()
	activationDone := make(chan struct{})
	go func() { defer close(activationDone); verify(a, pending, 402) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("native DNS barrier not reached")
	}
	lock, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer lock.Release()
	_, err = lock.Exec(ctx, "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
	require.NoError(t, err)
	admittedDone := make(chan struct{})
	go func() { defer close(admittedDone); create(a, "admitted-before-clear.r5c3.invalid", 201) }()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int
		require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'INSERT INTO org_custom_domains%'`).Scan(&waiting))
		if waiting > 0 {
			break
		}
		require.True(t, time.Now().Before(end), "native admitted INSERT barrier")
	}
	code, s = h.request(t, a, "DELETE", nil, h.admin)
	require.Equal(t, 200, code)
	require.False(t, s.HasBusinessEntitlement())
	require.Equal(t, clearedToken, h.stored(t))
	_, err = lock.Exec(ctx, "ROLLBACK")
	require.NoError(t, err)
	<-admittedDone
	releaseDNS()
	<-activationDone
	dns.mu.Lock()
	dns.blockHost = ""
	dns.mu.Unlock()
	results["clear_concurrency"] = "admitted create201; pre-admission activation402; subsequent paid denial"

	b.stop()
	b = h.start(t, 305)
	create(a, "after-clear.r5c3.invalid", 402)
	create(b, "after-clear-b.r5c3.invalid", 402)
	verify(a, pending, 402)
	verify(b, failed, 402)
	code, _ = call(a, "PUT", "/"+active+"/certificate", tlsBody, h.admin, "", "")
	require.Equal(t, 200, code)
	code, _ = call(a, "DELETE", "/"+extra, nil, h.admin, "", "")
	require.Equal(t, 409, code)
	code, _ = call(a, "DELETE", "/"+extra, nil, h.admin, a.base+"/"+org.Slug, "")
	require.Equal(t, 204, code)
	results["clear_active_TLS_safe_delete_old_file"] = "PASS"
	code, s = h.upload(t, a, "L1")
	require.Equal(t, 200, code)
	require.True(t, s.HasBusinessEntitlement())
	b.stop()
	b = h.start(t, 306)
	create(b, "recovery.r5c3.invalid", 201)
	failedAfterRecovery, err := repo.GetForOrg(ctx, uuid.MustParse(failed), org.ID)
	require.NoError(t, err)
	require.Equal(t, "failed", failedAfterRecovery.Status)
	dns.mu.RLock()
	proofBefore := dns.calls["pending.r5c3.invalid"]
	dns.mu.RUnlock()
	verify(a, pending, 200)
	dns.mu.RLock()
	require.Greater(t, dns.calls["pending.r5c3.invalid"], proofBefore)
	dns.mu.RUnlock()
	results["recovery_no_auto_reactivation"] = "failed row remains failed; pending activation uses fresh normal DNS validation (including normal worker paths)"
	code, s = h.upload(t, a, "L3")
	require.Equal(t, 200, code)
	require.True(t, s.HasBusinessEntitlement())
	require.True(t, h.stored(t) == h.fixtures["L3"])
	b.stop()
	b = h.start(t, 307)
	_, paidB := h.request(t, b, "GET", nil, h.admin)
	require.True(t, paidB.HasBusinessEntitlement())
	replicaObservedAt := time.Now()
	paidA := s
	exp := s.LicenseExpiresAt
	require.True(t, exp.Before(start.Add(checkInterval)))
	results["paid_observed_A"] = paidA.ObservedAt
	results["paid_observed_B"] = paidB.ObservedAt
	results["signed_exp"] = exp

	// Integration regression: official paid admission does not bypass primary
	// domain confirmation. Three equivalent800ms faults, sixteen actual native
	// HTTP requests per fault. No driver-side tenant mapping or mocked SQL.
	nativeFaults := []map[string]any{}
	for round := 0; round < 3; round++ {
		healthy, _ := call(a, "GET", "", nil, h.admin, "", activeHost)
		require.Equal(t, 200, healthy)
		blocker, err := pool.Acquire(ctx)
		require.NoError(t, err)
		_, err = blocker.Exec(ctx, "BEGIN; LOCK TABLE org_custom_domains IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)
		unlocked := make(chan struct{})
		go func() { time.Sleep(800 * time.Millisecond); _, _ = blocker.Exec(ctx, "ROLLBACK"); close(unlocked) }()
		type probe struct {
			code    int
			elapsed time.Duration
		}
		replies := make(chan probe, 16)
		var wg sync.WaitGroup
		for n := 0; n < 16; n++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				at := time.Now()
				code, _ := call(a, "GET", "", nil, h.admin, "", activeHost)
				replies <- probe{code, time.Since(at)}
			}()
		}
		wg.Wait()
		close(replies)
		<-unlocked
		blocker.Release()
		codes := map[int]int{}
		latency := []float64{}
		for reply := range replies {
			codes[reply.code]++
			latency = append(latency, float64(reply.elapsed)/float64(time.Millisecond))
			require.Equal(t, 503, reply.code)
			require.Less(t, reply.elapsed, 650*time.Millisecond)
		}
		require.Equal(t, 16, codes[503])
		nativeFaults = append(nativeFaults, map[string]any{"round": round + 1, "lock_ms": 800, "codes": codes, "latency_ms": latency})
		healthy, _ = call(a, "GET", "", nil, h.admin, "", activeHost)
		require.Equal(t, 200, healthy)
	}
	results["native_paid_domain_sql_failure"] = nativeFaults
	if gate := os.Getenv("R53_BEFORE_EXPIRY_GATE"); gate != "" {
		raw, _ := json.Marshal(map[string]string{"base": a.base, "org": org.ID.String(), "slug": org.Slug, "dir": dir})
		require.NoError(t, os.WriteFile(gate, raw, 0600))
	}
	pendingExpiryDone := make(chan string, 1)
	require.True(t, exp.Add(-3*time.Second).After(replicaObservedAt.Add(3*time.Minute+time.Second)), "fresh fixture must leave a full worker tick before final pending setup")
	go func() {
		defer close(pendingExpiryDone)
		time.Sleep(time.Until(exp.Add(-3 * time.Second)))
		pendingExpiryDone <- create(a, "pending-at-expiry.r5c3.invalid", 201)
	}()
	if python := os.Getenv("R53_BROWSER_PYTHON"); python != "" {
		wd, err := os.Getwd()
		require.NoError(t, err)
		repoRoot := filepath.Dir(filepath.Dir(wd))
		input := map[string]any{"backend": a.base, "org_slug": org.Slug, "org_id": org.ID.String(), "foreign_org_id": foreign.ID.String(), "email": user.Email, "password": password, "output": dir, "frontend": filepath.Join(repoRoot, "build/frontend"), "canonical": a.base + "/" + org.Slug, "domain": activeHost, "pending_id": pending, "failed_id": failed, "exp": exp.Unix(), "application_commit": os.Getenv("R53_APP_COMMIT")}
		data, _ := json.Marshal(input)
		write("browser-input.json", data)
		defer os.Remove(filepath.Join(dir, "browser-input.json"))
		runner := exec.Command(python, filepath.Join(repoRoot, "conformance/domain_official_acceptance.py"), "--input", filepath.Join(dir, "browser-input.json"))
		out, err := runner.CombinedOutput()
		if err != nil {
			_ = os.WriteFile(filepath.Join(dir, "browser-error.log"), out, 0600)
		}
		require.NoError(t, err, "official product-browser runner; protected sanitised evidence")
		results["browser"] = "executed; separate structured cases"
	}
	for time.Now().Before(exp) {
		time.Sleep(min(time.Until(exp), time.Second))
	}
	pendingAtExpiry, pendingCreated := <-pendingExpiryDone
	require.True(t, pendingCreated && pendingAtExpiry != "", "pre-expiry pending setup must complete")
	observed := time.Now()
	require.True(t, observed.Before(start.Add(checkInterval)))
	for index, p := range []*r41Process{a, b} {
		_, state := h.request(t, p, "GET", nil, h.admin)
		require.False(t, state.HasBusinessEntitlement())
		previous := []State{paidA, paidB}[index]
		require.Equal(t, previous.TokenFingerprint, state.TokenFingerprint)
		require.Equal(t, previous.ObservedAt, state.ObservedAt)
		create(p, "expired.r5c3.invalid", 402)
		verify(p, pendingAtExpiry, 402)
		verify(p, failed, 402)
		code, _ = call(p, "PUT", "/"+active+"/certificate", tlsBody, h.admin, "", "")
		require.Equal(t, 200, code)
		code, _ = call(p, "GET", "", nil, h.admin, "", activeHost)
		require.Equal(t, 200, code)
	}
	require.True(t, h.stored(t) == h.fixtures["L3"])
	d, err := repo.GetForOrg(ctx, uuid.MustParse(active), org.ID)
	require.NoError(t, err)
	require.Equal(t, "active", d.Status)
	require.Equal(t, org.ID, d.OrgID)
	b.stop()
	restart := h.start(t, 308)
	_, s = h.request(t, restart, "GET", nil, h.admin)
	require.False(t, s.HasBusinessEntitlement())
	create(restart, "restart.r5c3.invalid", 402)
	var previousCipher []byte
	require.NoError(t, pool.QueryRow(ctx, `SELECT cert_key_enc FROM org_custom_domains WHERE id=$1 AND org_id=$2`, active, org.ID).Scan(&previousCipher))
	tlsOutcome := make(chan int, 1)
	tlsEntered := make(chan struct{}, 2)
	tlsRelease := make(chan struct{})
	var tlsOnce sync.Once
	releaseTLS := func() { tlsOnce.Do(func() { close(tlsRelease) }) }
	t.Cleanup(releaseTLS)
	dns.mu.Lock()
	dns.blockHost = activeHost
	dns.entered = tlsEntered
	dns.release = tlsRelease
	dns.mu.Unlock()
	tlsDone := make(chan struct{})
	go func() {
		defer close(tlsDone)
		status, _ := call(a, "PUT", "/"+active+"/certificate", tlsBody, h.admin, "", "")
		require.Contains(t, []int{400, 402}, status, "proof-stage or paid-admission denial both fail closed")
		tlsOutcome <- status
	}()
	select {
	case <-tlsEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("native TLS DNS barrier")
	}
	dns.mu.Lock()
	dns.blockHost = ""
	dns.bad[activeHost] = true
	dns.mu.Unlock()
	status, revokedBody := call(a, "POST", "/"+active+"/verify", map[string]string{}, h.admin, "", "")
	require.Equal(t, 200, status)
	require.Equal(t, "failed", revokedBody["status"])
	releaseTLS()
	<-tlsDone
	d, err = repo.GetForOrg(ctx, uuid.MustParse(active), org.ID)
	require.NoError(t, err)
	require.Equal(t, "failed", d.Status)
	var afterCipher []byte
	require.NoError(t, pool.QueryRow(ctx, `SELECT cert_key_enc FROM org_custom_domains WHERE id=$1 AND org_id=$2`, active, org.ID).Scan(&afterCipher))
	require.True(t, bytes.Equal(previousCipher, afterCipher), "denied TLS operation must not change key material")
	results["TLS_race_denial_http"] = <-tlsOutcome
	results["TLS_concurrent_revocation"] = "failed row cannot use active continuity after stale good proof"
	results["official_pre_poll_expiry"] = "PASS"
	results["active_continuity_and_ownership_revocation"] = "PASS"
	results["observed_denial_at"] = observed
	results["first_possible_poll"] = start.Add(checkInterval)
	results["expired_SQL_token_unchanged"] = true
	results["restart_expired"] = true
}
