package license

import (
	"context"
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
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Actual two-process cmd/server boundary. Official paid profiles are optional,
// never replaced by a synthetic verifier key or typed paid state.
func TestR5C1NativeDomainAdmission(t *testing.T) {
	binary, redis, root := os.Getenv("R3_SERVER_BINARY"), os.Getenv("R3_REDIS_ADDR"), os.Getenv("R3_ARTIFACT_DIR") //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
	if binary == "" || redis == "" || root == "" {
		t.Skip("owned exact-source native binary, Redis and protected artefact root required")
	}
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	var schema int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&schema, &dirty))
	require.Equal(t, 195, schema)
	require.False(t, dirty)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Native domain QA", "native-domain-owned", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org.ID) })
	dir, err := os.MkdirTemp(root, "native-domains-")
	require.NoError(t, err)
	h := &r41Lab{owner: t, pool: pool, dir: dir, binary: binary, redis: redis, fixtures: map[string]string{}, client: &http.Client{Timeout: 10 * time.Second}}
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
	secretBytes := make([]byte, 48)
	_, err = rand.Read(secretBytes)
	require.NoError(t, err)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{"sub": "d3638490-eada-4ad0-9e84-fc2c934d4e73", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "is_admin": true, "is_super_admin": true})
	input := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	h.admin = input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	old := "owned-untrusted-old-file"
	if file := os.Getenv("R5C1_OFFICIAL_FIXTURE"); file != "" {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		old = strings.TrimSpace(string(b))
		h.fixtures["L1"] = old
	}
	write("old-licence.jwt", []byte(old))
	cfg := map[string]any{"database": map[string]any{"mode": "external", "dsn": os.Getenv("R3_TEST_DSN")}, "redis": map[string]any{"addr": redis}, "auth": map[string]any{"admin_secret": secret, "signing_key_file": filepath.Join(dir, "oidc.pem")}, "license": map[string]any{"key_file": filepath.Join(dir, "old-licence.jwt"), "enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	b, _ := json.Marshal(cfg)
	write("base-config.json", b)
	startA := time.Now()
	a := h.start(t, 201)
	second := h.start(t, 202)
	endpoint := "/api/v1/organizations/" + org.ID.String() + "/custom-domains"
	create := func(p *r41Process, host string, auth bool) (int, map[string]any) {
		body, _ := json.Marshal(map[string]string{"domain": host})
		req, _ := http.NewRequest("POST", p.base+endpoint, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		if auth {
			req.Header.Set("Authorization", "Bearer "+h.admin)
		}
		res, err := h.client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		require.NoError(t, err)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		return res.StatusCode, decoded
	}
	for _, p := range []*r41Process{a, second} {
		_, state := h.request(t, p, "GET", nil, h.admin)
		require.False(t, state.HasBusinessEntitlement())
		require.Equal(t, 1, state.OrgLimit)
		require.False(t, state.AuthBlocked)
		code, body := create(p, "native-owned.example.invalid", true)
		require.Equal(t, 402, code)
		require.Equal(t, "business_entitlement_required", body["code"])
		code, _ = create(p, "native-owned.example.invalid", false)
		require.Equal(t, 401, code)
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM org_custom_domains WHERE org_id=$1`, org.ID).Scan(&count))
	require.Zero(t, count)
	results := map[string]any{"community_two_native": "PASS", "unauthenticated_precedence": "PASS", "schema": schema, "dirty": dirty, "official_business": "BLOCKED_PENDING_AUTHORIZED_FIXTURE", "official_short_expiry": "BLOCKED_PENDING_AUTHORIZED_FIXTURE", "native_dns_activation": "NOT_RUN; no authorized resolvable DNS fixture"}
	defer func() {
		data, _ := json.MarshalIndent(results, "", "  ")
		require.NoError(t, os.WriteFile(filepath.Join(root, "native-domains-result.json"), data, 0600))
	}()
	if len(h.fixtures) == 0 {
		t.Run("official Business and short expiry", func(t *testing.T) {
			t.Skip("TEST mode disabled; enablement requires explicit approval; no official fixture issued")
		})
		return
	}
	token := h.fixtures["L1"]
	lic, err := ParseLicenseToken(token)
	require.NoError(t, err, "unchanged fixed-key production verifier")
	var installation string
	require.NoError(t, pool.QueryRow(ctx, `SELECT installation_uuid::text FROM installation WHERE id=1`).Scan(&installation))
	require.Equal(t, installation, lic.InstallationID)
	require.Equal(t, "business", lic.Tier)
	code, state := h.upload(t, a, "L1")
	require.Equal(t, 200, code)
	require.True(t, state.HasBusinessEntitlement())
	require.Equal(t, token, h.stored(t))
	replica := h.start(t, 203)
	_, stateB := h.request(t, replica, "GET", nil, h.admin)
	require.True(t, stateB.HasBusinessEntitlement())
	hash := sha256.Sum256([]byte(token))
	results["fixture_sha256"] = hex.EncodeToString(hash[:])
	results["signed_exp"] = lic.ExpiresAt
	results["official_business"] = "PASS"
	for i, p := range []*r41Process{a, replica} {
		host := []string{"before-a.example.invalid", "before-b.example.invalid"}[i]
		code, _ = create(p, host, true)
		require.Equal(t, 201, code)
	}
	require.Less(t, time.Until(lic.ExpiresAt), 260*time.Second)
	require.Greater(t, time.Until(lic.ExpiresAt), time.Second)
	for time.Now().Before(lic.ExpiresAt) {
		time.Sleep(min(time.Until(lic.ExpiresAt), time.Second))
	}
	require.True(t, time.Now().Before(startA.Add(checkInterval)), "expiry must precede first SQL ticker")
	for _, p := range []*r41Process{a, replica} {
		_, s := h.request(t, p, "GET", nil, h.admin)
		require.False(t, s.HasBusinessEntitlement())
		code, _ = create(p, "after-exp.example.invalid", true)
		require.Equal(t, 402, code)
	}
	require.Equal(t, token, h.stored(t))
	restart := h.start(t, 204)
	_, state = h.request(t, restart, "GET", nil, h.admin)
	require.False(t, state.HasBusinessEntitlement())
	results["official_short_expiry"] = "PASS"
	code, state = h.request(t, a, "DELETE", nil, h.admin)
	require.Equal(t, 200, code)
	require.False(t, state.HasBusinessEntitlement())
	require.Equal(t, clearedToken, h.stored(t))
	cleared := h.start(t, 205)
	_, state = h.request(t, cleared, "GET", nil, h.admin)
	require.False(t, state.HasBusinessEntitlement())
	results["clear_restart_old_file"] = "PASS"
}
