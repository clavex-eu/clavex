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
	"github.com/clavex-eu/clavex/internal/testsupport"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type r41Process struct {
	cmd  *exec.Cmd
	base string
	stop func()
}
type r41Lab struct {
	owner                               *testing.T
	pool                                *pgxpool.Pool
	dir, binary, redis, admin, nonSuper string
	fixtures                            map[string]string
	client                              *http.Client
}

func r41NativeLab(t *testing.T) *r41Lab {
	t.Helper()
	binary, redis, fixtureDir := os.Getenv("R3_SERVER_BINARY"), os.Getenv("R3_REDIS_ADDR"), os.Getenv("R41_FIXTURE_DIR")
	if binary == "" || redis == "" || fixtureDir == "" {
		t.Skip("owned native binary, Redis and authorized fixture directory required")
	}
	pool := ownedAuthorityPool(t)
	h := &r41Lab{owner: t, pool: pool, binary: binary, redis: redis, fixtures: map[string]string{}, client: &http.Client{Timeout: 15 * time.Second}}
	var installation string
	if err := pool.QueryRow(context.Background(), `SELECT installation_uuid::text FROM installation WHERE id=1`).Scan(&installation); err != nil {
		t.Fatal("owned installation lookup failed")
	}
	for _, name := range []string{"L1", "L2", "L3"} {
		b, err := os.ReadFile(filepath.Join(fixtureDir, name+".jwt"))
		if err != nil {
			t.Fatal("authorized fixture unavailable")
		}
		lic, err := ParseLicenseToken(string(b))
		if err != nil {
			t.Fatal("official fixture rejected by unchanged production verifier")
		}
		if name != "L3" && lic.InstallationID != installation {
			t.Fatal("fixture not bound to owned installation")
		}
		if name == "L3" && (lic.InstallationID == installation || lic.InstallationID == "" || lic.InstallationID == "*") {
			t.Fatal("wrong-binding fixture unsafe")
		}
		if (name == "L2" && lic.Tier != "enterprise") || (name != "L2" && lic.Tier != "business") {
			t.Fatal("unexpected signed tier")
		}
		h.fixtures[name] = string(b)
	}
	root := os.Getenv("R3_ARTIFACT_DIR") //nolint:misspell // R3_ARTIFACT_DIR is the established acceptance-harness environment contract.
	if root == "" {
		t.Fatal("protected native artefact directory required")
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal("artefact directory failed")
	}
	var err error
	h.dir, err = os.MkdirTemp(root, "trusted-")
	if err != nil {
		t.Fatal("unique directory failed")
	}
	secret := make([]byte, 48)
	if _, err = rand.Read(secret); err != nil {
		t.Fatal("management secret failed")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("owned OIDC key failed")
	}
	writeExclusive := func(name string, b []byte) {
		f, e := os.OpenFile(filepath.Join(h.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal("exclusive native material failed")
		}
		defer f.Close()
		if _, e = f.Write(b); e != nil {
			t.Fatal("native material write failed")
		}
	}
	writeExclusive("oidc.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	writeExclusive("old-licence.jwt", []byte(h.fixtures["L1"]))
	token := func(super bool) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		b, _ := json.Marshal(map[string]any{"sub": "d3638490-eada-4ad0-9e84-fc2c934d4e73", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "is_admin": true, "is_super_admin": super})
		input := header + "." + base64.RawURLEncoding.EncodeToString(b)
		mac := hmac.New(sha256.New, []byte(base64.RawURLEncoding.EncodeToString(secret)))
		mac.Write([]byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
	h.admin = token(true)
	h.nonSuper = token(false)
	// Native configuration is exclusively owned, no licence key or verifier override.
	cfg := map[string]any{"database": map[string]any{"mode": "external", "dsn": os.Getenv("R3_TEST_DSN")}, "redis": map[string]any{"addr": redis}, "auth": map[string]any{"admin_secret": base64.RawURLEncoding.EncodeToString(secret), "signing_key_file": filepath.Join(h.dir, "oidc.pem")}, "license": map[string]any{"key_file": filepath.Join(h.dir, "old-licence.jwt"), "enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	b, _ := json.Marshal(cfg)
	writeExclusive("base-config.json", b)
	return h
}
func (h *r41Lab) start(t *testing.T, index int) *r41Process {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("owned listener failed")
	}
	addr := l.Addr().String()
	l.Close()
	b, err := os.ReadFile(filepath.Join(h.dir, "base-config.json"))
	if err != nil {
		t.Fatal("base config failed")
	}
	var cfg map[string]any
	json.Unmarshal(b, &cfg)
	cfg["http"] = map[string]any{"addr": addr, "base_domain": "localhost"}
	cfg["auth"].(map[string]any)["issuer_base"] = "http://" + addr
	b, _ = json.Marshal(cfg)
	file := filepath.Join(h.dir, fmt.Sprintf("server-%d.json", index))
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("exclusive config failed")
	}
	f.Write(b)
	f.Close()
	log, err := os.OpenFile(filepath.Join(h.dir, fmt.Sprintf("server-%d.log", index)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("native log failed")
	}
	cmd := exec.Command(h.binary, "-config", file)
	containerName := ""
	if dns := os.Getenv("R53_DNS_ADDR"); dns != "" {
		if dns != "127.0.0.2" || !testsupport.ProtectedEvidenceDirectory(h.dir) {
			t.Fatal("owned DNS/container boundary required")
		}
		containerName = fmt.Sprintf("clavex-r5c3-native-%d-%s", index, filepath.Base(h.dir))
		cmd = exec.Command("docker", "run", "--rm", "--name", containerName, "--label", "clavex.lab=r5c3-a", "--network", "host", "--dns", dns, "--mount", "type=bind,src="+os.Getenv("R3_ARTIFACT_DIR")+",dst="+os.Getenv("R3_ARTIFACT_DIR")+",readonly", "--env", "CLAVEX_RUN_MIGRATIONS=false", "--env", "CLAVEX_CLOUD_CNAME_TARGET=edge.r5c3.invalid", "debian:bookworm-slim", h.binary, "-config", file) //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
	}

	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "CLAVEX_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVEX_RUN_MIGRATIONS=false")
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		t.Fatal("native startup failed")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			if containerName != "" {
				_ = exec.Command("docker", "rm", "-f", containerName).Run()
			}
			_ = cmd.Process.Kill()
			_ = log.Close()
		})
	}
	h.owner.Cleanup(stop)
	p := &r41Process{cmd: cmd, base: "http://" + addr, stop: stop}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		req, _ := http.NewRequest("GET", p.base+"/api/v1/superadmin/license", nil)
		req.Header.Set("Authorization", "Bearer "+h.admin)
		res, e := h.client.Do(req)
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return p
			}
		}
		select {
		case <-done:
			t.Fatal("native exited; see protected log")
		default:
		}
	}
	t.Fatal("native readiness failed")
	return nil
}
func (h *r41Lab) request(t *testing.T, p *r41Process, method string, body any, credential string) (int, State) {
	t.Helper()
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, p.base+"/api/v1/superadmin/license", strings.NewReader(string(data)))
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Content-Type", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal("native HTTP failure; no body or credential exported")
	}
	defer res.Body.Close()
	var s State
	if res.StatusCode == 200 {
		if json.NewDecoder(res.Body).Decode(&s) != nil {
			t.Fatal("State decode failed")
		}
	}
	return res.StatusCode, s
}
func (h *r41Lab) upload(t *testing.T, p *r41Process, name string) (int, State) {
	return h.request(t, p, "PUT", map[string]string{"token": h.fixtures[name]}, h.admin)
}
func (h *r41Lab) stored(t *testing.T) string {
	t.Helper()
	var raw string
	if err := h.pool.QueryRow(context.Background(), `SELECT COALESCE(license_token,'') FROM installation WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal("owned authority query failed")
	}
	return raw
}
func (h *r41Lab) wait(t *testing.T, p *r41Process, tier, authority string) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < 5*time.Minute+25*time.Second {
		code, s := h.request(t, p, "GET", nil, h.admin)
		if code == 200 && s.Tier == tier && s.Authority == authority && !s.Stale {
			t.Logf("real SQL ticker convergence in %.2fs", time.Since(start).Seconds())
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("other native replica did not converge through real production ticker")
}

func TestR41NativeTrustedBusiness(t *testing.T) {
	h := r41NativeLab(t)
	ctx := context.Background()
	if _, err := h.pool.Exec(ctx, `UPDATE installation SET license_token=NULL,first_violation_at=NULL WHERE id=1`); err != nil {
		t.Fatal("owned legacy initialization failed")
	}
	a, b := h.start(t, 1), h.start(t, 2)
	t.Run("CommunityBaseline", func(t *testing.T) {
		for _, p := range []*r41Process{a, b} {
			code, s := h.request(t, p, "GET", nil, h.admin)
			if code != 200 || s.Tier != "community" || s.OrgLimit != 1 || s.HasBusinessEntitlement() {
				t.Fatal("Community initial policy changed")
			}
		}
	})
	t.Run("BusinessPersistAndRealFiveMinuteConvergence", func(t *testing.T) {
		code, s := h.upload(t, a, "L1")
		if code != 200 || s.Tier != "business" || !s.HasBusinessEntitlement() || h.stored(t) != h.fixtures["L1"] {
			t.Fatal("Business persist-before-publish failed")
		}
		h.wait(t, b, "business", "licensed")
	})
	t.Run("EnterpriseAndIndependentReplica", func(t *testing.T) {
		code, s := h.upload(t, a, "L2")
		if code != 200 || s.Tier != "enterprise" || !s.HasBusinessEntitlement() || h.stored(t) != h.fixtures["L2"] {
			t.Fatal("Enterprise transition failed")
		}
		h.wait(t, b, "enterprise", "licensed")
		code, _ = h.request(t, a, "DELETE", nil, h.nonSuper)
		if code != 403 && code != 401 {
			t.Fatal("paid tier admitted non-superadmin")
		}
	})
	t.Run("WrongInstallationNoMutation", func(t *testing.T) {
		before := h.stored(t)
		_, state := h.request(t, a, "GET", nil, h.admin)
		code, _ := h.upload(t, a, "L3")
		_, after := h.request(t, a, "GET", nil, h.admin)
		if code != 422 || h.stored(t) != before || after.TokenFingerprint != state.TokenFingerprint || !after.HasBusinessEntitlement() {
			t.Fatal("wrong installation changed authority")
		}
	})
	t.Run("ClearAndReplicaDowngrade", func(t *testing.T) {
		code, s := h.request(t, a, "DELETE", nil, h.admin)
		if code != 200 || s.HasBusinessEntitlement() || h.stored(t) != clearedToken {
			t.Fatal("clear failed")
		}
		h.wait(t, b, "community", "cleared")
	})
	t.Run("RestartIgnoresGenuineOldLicence", func(t *testing.T) {
		if code, _ := h.request(t, a, "DELETE", nil, h.admin); code != 200 {
			t.Fatal("restart clear setup failed")
		}
		a.cmd.Process.Kill()
		a = h.start(t, 3)
		_, s := h.request(t, a, "GET", nil, h.admin)
		if s.Authority != "cleared" || s.HasBusinessEntitlement() || h.stored(t) != clearedToken {
			t.Fatal("old genuine file restored paid licence")
		}
	})
	t.Run("CompetingPaidUploadAndClear", func(t *testing.T) {
		for _, p := range []*r41Process{a, b} {
			if code, _ := h.request(t, p, "DELETE", nil, h.admin); code != 200 {
				t.Fatal("restrictive concurrent setup failed")
			}
		}
		tx, err := h.pool.Begin(ctx)
		if err != nil {
			t.Fatal("owned row-lock transaction failed")
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT id FROM installation WHERE id=1 FOR UPDATE`); err != nil {
			t.Fatal("owned authority lock failed")
		}
		start := make(chan struct{})
		codes := make(chan int, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; code, _ := h.upload(t, a, "L1"); codes <- code }()
		go func() { defer wg.Done(); <-start; code, _ := h.request(t, b, "DELETE", nil, h.admin); codes <- code }()
		close(start)
		time.Sleep(200 * time.Millisecond)
		select {
		case <-codes:
			t.Fatal("mutation returned before authoritative row lock released")
		default:
		}
		for _, p := range []*r41Process{a, b} {
			_, s := h.request(t, p, "GET", nil, h.admin)
			if s.HasBusinessEntitlement() {
				t.Fatal("paid publication before persistence")
			}
		}
		if tx.Commit(ctx) != nil {
			t.Fatal("owned row-lock release failed")
		}
		wg.Wait()
		close(codes)
		for code := range codes {
			if code != 200 {
				t.Fatal("competing authorized writer failed")
			}
		}
		raw := h.stored(t)
		if raw != clearedToken && raw != h.fixtures["L1"] {
			t.Fatal("authority is not one complete committed writer")
		}
		code, _ := h.request(t, a, "DELETE", nil, h.admin)
		if code != 200 {
			t.Fatal("final protective clear failed")
		}
	})
	var version int
	var dirty bool
	if h.pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&version, &dirty) != nil || version != 195 || dirty {
		t.Fatal("schema195 changed")
	}
}
