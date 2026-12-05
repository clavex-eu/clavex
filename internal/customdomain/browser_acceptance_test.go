package customdomain

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Actual UI/backend, synthetic account and service-created DNS fixture. Paid
// fixture setup is typed and explicitly does not prove official Business admission.
func TestR5C1ProductBrowser(t *testing.T) {
	binary, python, root := os.Getenv("R3_SERVER_BINARY"), os.Getenv("R5C1_BROWSER_PYTHON"), os.Getenv("R3_ARTIFACT_DIR") //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
	if binary == "" || python == "" || root == "" {
		t.Skip("owned native binary, approved Playwright runner and protected output required")
	}
	ctx, pool, _ := ownedDB(t)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "Owned browser QA", "browser-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org.ID)
	foreign, err := orgs.Create(ctx, "Owned foreign browser QA", "foreign-browser-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, foreign.ID)
	users := repository.NewUserRepository(pool)
	user, err := users.Create(ctx, org.ID, "qa@example.invalid", nil, nil)
	require.NoError(t, err)
	random := make([]byte, 32)
	_, err = rand.Read(random)
	require.NoError(t, err)
	password := hex.EncodeToString(random)
	require.NoError(t, users.SetPassword(ctx, user.ID, password))
	role, err := users.CreateRole(ctx, org.ID, "admin", nil)
	require.NoError(t, err)
	require.NoError(t, users.AssignRole(ctx, user.ID, role.ID))
	svc := New(repository.NewCustomDomainRepository(pool), capability.New(func() license.State { return paid("business") }), resolveFunc(func(context.Context, string) (string, error) { return "edge.example.invalid", nil }), "edge.example.invalid", nil)
	domain, err := svc.Create(ctx, org.ID, "browser-"+uuid.NewString()+".example.invalid")
	require.NoError(t, err)
	domain, err = svc.Verify(ctx, org.ID, domain.ID)
	require.NoError(t, err)
	dir, err := os.MkdirTemp(root, "browser-")
	require.NoError(t, err)
	write := func(name string, b []byte) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		require.NoError(t, err)
		defer f.Close()
		_, err = f.Write(b)
		require.NoError(t, err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	write("oidc.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	l.Close()
	cfg := map[string]any{"http": map[string]any{"addr": addr, "base_domain": "localhost"}, "database": map[string]any{"mode": "external", "dsn": os.Getenv("R5C_TEST_DSN")}, "redis": map[string]any{"addr": os.Getenv("R5C_REDIS_ADDR")}, "auth": map[string]any{"admin_secret": password, "signing_key_file": filepath.Join(dir, "oidc.pem"), "issuer_base": "http://" + addr}, "license": map[string]any{"enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	b, _ := json.Marshal(cfg)
	write("server.json", b)
	log, err := os.OpenFile(filepath.Join(dir, "server.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	require.NoError(t, err)
	defer log.Close()
	cmd := exec.Command(binary, "-config", filepath.Join(dir, "server.json"))
	cmd.Env = append(os.Environ(), "CLAVEX_RUN_MIGRATIONS=false")
	cmd.Stdout = log
	cmd.Stderr = log
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		client := http.Client{Timeout: time.Second}
		res, e := client.Get("http://" + addr + "/healthz")
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		require.True(t, time.Now().Before(end), "owned browser native readiness")
	}
	cwd, err := os.Getwd()
	require.NoError(t, err)
	repo := filepath.Dir(filepath.Dir(cwd))
	info := map[string]string{"foreign_org_id": foreign.ID.String(), "foreign_domain": "foreign-owned.example.invalid", "backend": "http://" + addr, "org_slug": org.Slug, "email": user.Email, "password": password, "org_id": org.ID.String(), "domain": domain.Domain, "domain_id": domain.ID.String(), "canonical": "http://" + addr + "/" + org.Slug, "frontend": filepath.Join(repo, "build/frontend"), "output": dir, "application_commit": os.Getenv("R5C1_APP_COMMIT")}
	b, _ = json.Marshal(info)
	write("input.json", b)
	defer os.Remove(filepath.Join(dir, "input.json"))
	defer os.Remove(filepath.Join(dir, "server.json"))
	defer os.Remove(filepath.Join(dir, "oidc.pem"))
	runner := exec.Command(python, filepath.Join(repo, "conformance/domain_product_acceptance.py"), "--input", filepath.Join(dir, "input.json"))
	runner.Stdout = log
	runner.Stderr = log
	require.NoError(t, runner.Run(), "real product-browser acceptance; sanitised result in protected directory")
}
