package license

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

// This opt-in driver runs exact unmodified native cmd/server binaries. Its HMAC
// management credentials and RSA OIDC key belong only to this disposable lab.
// It never creates a licence signing key or substitutes the production verifier.
func TestNativeSQLAuthorityTwoServers(t *testing.T) {
	binary := os.Getenv("R3_SERVER_BINARY")
	redisAddr := os.Getenv("R3_REDIS_ADDR")
	if binary == "" || redisAddr == "" {
		t.Skip("R3_SERVER_BINARY and R3_REDIS_ADDR required for owned two-server acceptance")
	}
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `UPDATE installation SET license_token=NULL,first_violation_at=NULL WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if base := os.Getenv("R3_ARTIFACT_DIR"); base != "" { //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
		if err := os.MkdirAll(base, 0700); err != nil {
			t.Fatal(err)
		}
		var err error
		dir, err = os.MkdirTemp(base, "native-")
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("owned OIDC key generation failed")
	}
	keyFile := filepath.Join(dir, "oidc.pem")
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	secretBytes := make([]byte, 48)
	_, _ = rand.Read(secretBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	oldFile := filepath.Join(dir, "old-mounted-licence.jwt")
	if err = os.WriteFile(oldFile, []byte("untrusted-old-file-must-never-be-read"), 0600); err != nil {
		t.Fatal(err)
	}
	makeToken := func(super bool) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		data, _ := json.Marshal(map[string]any{"sub": "d3638490-eada-4ad0-9e84-fc2c934d4e73", "iat": time.Now().Unix(), "exp": time.Now().Add(15 * time.Minute).Unix(), "is_admin": true, "is_super_admin": super})
		input := header + "." + base64.RawURLEncoding.EncodeToString(data)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	token := makeToken(true)
	nonSuper := makeToken(false)
	client := &http.Client{Timeout: 15 * time.Second}
	type process struct {
		cmd     *exec.Cmd
		base    string
		done    chan error
		log     *os.File
		started time.Time
	}
	start := func(index int) *process {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		_ = listener.Close()
		file := filepath.Join(dir, fmt.Sprintf("server-%d.json", index))
		cfg := map[string]any{"http": map[string]any{"addr": addr, "base_domain": "localhost"}, "database": map[string]any{"mode": "external", "dsn": os.Getenv("R3_TEST_DSN")}, "redis": map[string]any{"addr": redisAddr}, "auth": map[string]any{"admin_secret": secret, "signing_key_file": keyFile, "issuer_base": "http://" + addr}, "license": map[string]any{"key_file": oldFile, "enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
		data, _ := json.Marshal(cfg)
		if err = os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		log, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("server-%d.log", index)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(binary, "-config", file)
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "CLAVEX_") {
				cmd.Env = append(cmd.Env, v)
			}
		}
		cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false")
		cmd.Stdout = log
		cmd.Stderr = log
		p := &process{cmd: cmd, base: "http://" + addr, done: make(chan error, 1), log: log, started: time.Now()}
		if err = cmd.Start(); err != nil {
			t.Fatal("native server start failed")
		}
		go func() { p.done <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = log.Close() })
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			req, _ := http.NewRequest("GET", p.base+"/api/v1/superadmin/license", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			if res, err := client.Do(req); err == nil {
				_ = res.Body.Close()
				if res.StatusCode == 200 {
					return p
				}
			}
			select {
			case <-p.done:
				t.Fatal("native process exited before ready; see protected local server log")
			default:
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("native process not ready within owned startup budget")
		return nil
	}
	request := func(p *process, method, suffix, body, credential string) (int, State) {
		req, _ := http.NewRequest(method, p.base+"/api/v1/superadmin/license"+suffix, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("native HTTP request failed")
		}
		defer res.Body.Close()
		var s State
		if res.StatusCode == 200 {
			if err = json.NewDecoder(res.Body).Decode(&s); err != nil {
				t.Fatal("invalid State JSON")
			}
		}
		return res.StatusCode, s
	}
	a := start(1)
	b := start(2)
	t.Run("CommunityAndManagementAdmission", func(t *testing.T) {
		for _, p := range []*process{a, b} {
			code, s := request(p, "GET", "", "", token)
			if code != 200 || s.Authority != "legacy" || s.HasBusinessEntitlement() {
				t.Fatal("initial SQL Community state failed")
			}
		}
		for _, credential := range []string{"", nonSuper, "invalid-management-signature"} {
			code, _ := request(a, "DELETE", "", "", credential)
			if code != 401 && code != 403 {
				t.Fatal("unauthorized mutation admitted")
			}
		}
		code, _ := request(a, "PUT", "", `{"token":"untrusted-signature"}`, token)
		if code != 422 {
			t.Fatal("untrusted licence signature admitted")
		}
		var legacy bool
		if err := pool.QueryRow(ctx, `SELECT license_token IS NULL FROM installation WHERE id=1`).Scan(&legacy); err != nil || !legacy {
			t.Fatal("denial had durable licence effect")
		}
		// Cookie-authenticated new mutations must retain CSRF protection.
		req, _ := http.NewRequest("DELETE", a.base+"/api/v1/superadmin/license", nil)
		req.AddCookie(&http.Cookie{Name: "clavex_admin", Value: token})
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("CSRF request failed")
		}
		_ = res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("missing CSRF accepted")
		}
	})
	t.Run("AuthorizedBootstrapAndClear", func(t *testing.T) {
		code, s := request(a, "POST", "/bootstrap", `{"community":true}`, token)
		if code != 200 || s.Authority != "community" {
			t.Fatal("authorized bootstrap failed")
		}
		code, _ = request(a, "POST", "/bootstrap", `{"community":true}`, token)
		if code != 200 {
			t.Fatal("idempotent bootstrap failed")
		}
		code, s = request(a, "DELETE", "", "", token)
		if code != 200 || s.Authority != "cleared" {
			t.Fatal("clear failed")
		}
		code, _ = request(a, "POST", "/bootstrap", `{"community":true}`, token)
		if code != 409 {
			t.Fatal("clear undone by bootstrap")
		}
	})
	t.Run("ActualFiveMinuteOtherReplicaConvergence", func(t *testing.T) {
		// Only replica a accepted the clear. Replica b must independently observe
		// that committed API change through its real unmodified five-minute ticker.
		_, before := request(b, "GET", "", "", token)
		if before.Authority != "legacy" {
			t.Fatal("second replica changed without observation")
		}
		deadline := b.started.Add(checkInterval + 35*time.Second)
		for time.Now().Before(deadline) {
			_, s := request(b, "GET", "", "", token)
			if s.Authority == "cleared" && !s.Stale && s.ObservedAt.After(b.started.Add(4*time.Minute)) {
				t.Log("actual native production five-minute refresh observed committed authorized clear")
				return
			}
			time.Sleep(time.Second)
		}
		t.Fatal("real production cadence did not converge within five minutes plus budget")
	})
	t.Run("ConcurrentAuthorizedWriters", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, p := range []*process{a, b} {
			wg.Add(1)
			go func(p *process) {
				defer wg.Done()
				code, s := request(p, "DELETE", "", "", token)
				if code != 200 || s.Authority != "cleared" {
					t.Error("concurrent clear failed")
				}
			}(p)
		}
		wg.Wait()
	})
	t.Run("SQLFailureAndRecovery", func(t *testing.T) {
		container := os.Getenv("R3_POSTGRES_CONTAINER")
		if container == "" {
			t.Skip("owned postgres container required for outage")
		}
		// This HTTP request traverses general middleware; it is not a direct
		// Checker.State() responsiveness probe. Warm only the normal request
		// path before pausing SQL, then test the bounded mutation failure.
		if code, _ := request(a, "GET", "", "", token); code != 200 {
			t.Fatal("pre-outage admission failed")
		}
		if err := exec.Command("docker", "pause", container).Run(); err != nil {
			t.Fatal("owned SQL pause failed")
		}
		defer func() { _ = exec.Command("docker", "unpause", container).Run() }()
		before := time.Now()
		if code, _ := request(a, "DELETE", "", "", token); code != 503 {
			t.Fatal("SQL outage mutation reported success")
		}
		if time.Since(before) > 14*time.Second {
			t.Fatal("licence mutation exceeded observation budget allowance")
		}
		// General HTTP cache misses can require SQL. Recover SQL BEFORE making
		// another HTTP request. R2 barrier tests separately prove State has no SQL.
		if err := exec.Command("docker", "unpause", container).Run(); err != nil {
			t.Fatal("owned SQL recovery failed")
		}
		_, state := request(a, "GET", "", "", token)
		if !state.Stale || state.Authority != "cleared" || state.HasBusinessEntitlement() {
			t.Fatal("SQL failure erased restrictive accepted authority")
		}
	})
	t.Run("CheckerStateAndGeneralHTTPOutageAreDistinct", func(t *testing.T) {
		container := os.Getenv("R3_POSTGRES_CONTAINER")
		if container == "" {
			t.Skip("owned postgres container required for outage diagnostic")
		}
		local := NewChecker(pool, nil, true)
		local.refresh(ctx)
		if local.State().Authority != "cleared" {
			t.Fatal("local restrictive authority not established")
		}
		if err := exec.Command("docker", "pause", container).Run(); err != nil {
			t.Fatal("owned SQL pause failed")
		}
		defer func() { _ = exec.Command("docker", "unpause", container).Run() }()
		local.transition.Lock()
		before := time.Now()
		for i := 0; i < 1000; i++ {
			if local.State().HasBusinessEntitlement() {
				t.Fatal("restrictive state gained entitlement")
			}
		}
		local.transition.Unlock()
		if time.Since(before) > time.Second {
			t.Fatal("local State reader blocked on writer or SQL")
		}
		// A new owned .invalid Host has no cached custom-domain entry. Its
		// middleware repository lookup legitimately needs SQL; cancellation,
		// rather than universal HTTP availability, is the expected boundary.
		deadline, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(deadline, "GET", a.base+"/api/v1/superadmin/license", nil)
		req.Host = fmt.Sprintf("r41-%d.invalid", time.Now().UnixNano())
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if res != nil {
			res.Body.Close()
		}
		// DOMAIN-AVAIL-1 deliberately replaces the inherited client-deadline
		// expectation with a bounded, fail-closed server response.
		if err != nil || res == nil || res.StatusCode != http.StatusServiceUnavailable {
			t.Fatal("SQL-dependent HTTP path did not return bounded503")
		}
		if deadline.Err() != nil {
			t.Fatal("server failure exceeded caller deadline")
		}
		t.Log("local State remained responsive; uncached HTTP resolution failed closed with503")
	})
	t.Run("RestartOldFileAndRecovery", func(t *testing.T) {
		// Start a fresh native process with the same configured old file after clear.
		_ = a.cmd.Process.Kill()
		a = start(3)
		_, s := request(a, "GET", "", "", token)
		if s.Authority != "cleared" || s.HasBusinessEntitlement() {
			t.Fatal("restart imported old file")
		}
		code, s := request(a, "DELETE", "", "", token)
		if code != 200 || s.Stale {
			t.Fatal("SQL recovery failed")
		}
	})

	var version int
	var dirty bool
	if err := pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty); err != nil || version != 195 || dirty {
		t.Fatal("schema195 changed")
	}
}
