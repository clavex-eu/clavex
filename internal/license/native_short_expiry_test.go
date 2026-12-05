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
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in official-authority acceptance. Never accepts a test verification key,
// changes the clock, or adds a remote refresh endpoint. The second native
// replica starts after commit, so its real startup observation loads SQL.
func TestR42OfficialNativePrePollExpiry(t *testing.T) {
	fixture, binary, redis := os.Getenv("R42_FIXTURE_FILE"), os.Getenv("R3_SERVER_BINARY"), os.Getenv("R3_REDIS_ADDR")
	if fixture == "" || binary == "" || redis == "" {
		t.Skip("official short fixture and owned exact R4 binary/Redis required")
	}
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal("protected official fixture unavailable")
	}
	token := strings.TrimSpace(string(raw))
	lic, err := ParseLicenseToken(token)
	if err != nil {
		t.Fatal("official fixture rejected by unchanged production verifier")
	}
	pub, err := parsePublicKey(licensePublicKeyPEM)
	if err != nil || !verifyIndependentFixture(pub, token) {
		t.Fatal("independent fixed-key ECDSA check failed")
	}
	parts := strings.Split(token, ".")
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal("signed claims unavailable")
	}
	var claims struct {
		Iat int64 `json:"iat"`
		Nbf int64 `json:"nbf"`
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(claimsBytes, &claims) != nil || claims.Exp-claims.Iat != 240 || claims.Nbf != claims.Iat || time.Until(lic.ExpiresAt) < 180*time.Second || lic.Tier != "business" || lic.OrgLimit != 9999 {
		t.Fatal("official fixture is not a fresh exact business_240s profile")
	}
	var installation string
	if pool.QueryRow(ctx, `SELECT installation_uuid::text FROM installation WHERE id=1`).Scan(&installation) != nil || lic.InstallationID != installation {
		t.Fatal("official fixture installation mismatch")
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal("accepted native binary unavailable")
	}
	bh := sha256.Sum256(data)
	if hex.EncodeToString(bh[:]) != "e4cac2fdd87d7475750d3cff1a9302bb7777675bee0cb63c18a9588fe643f28d" {
		t.Fatal("native binary differs from pinned R4.1 accepted artefact")
	}
	var count int
	if pool.QueryRow(ctx, `SELECT count(*) FROM organizations`).Scan(&count) != nil || count != 0 {
		t.Fatal("requires empty owned organization fixtures")
	}
	var org string
	if pool.QueryRow(ctx, `INSERT INTO organizations(name,slug) VALUES('R42 disposable','r42-expiry') RETURNING id::text`).Scan(&org) != nil {
		t.Fatal("owned organization fixture failed")
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, org) })
	if _, err = pool.Exec(ctx, `UPDATE installation SET license_token=NULL,first_violation_at=NULL WHERE id=1`); err != nil {
		t.Fatal("owned initial authority reset failed")
	}
	root := os.Getenv("R3_ARTIFACT_DIR") //nolint:misspell // Established test environment identifier; renaming would break the external harness contract.
	if root == "" {
		t.Fatal("protected artefact root required")
	}
	dir, err := os.MkdirTemp(root, "short-expiry-")
	if err != nil {
		t.Fatal("unique protected native directory failed")
	}
	h := &r41Lab{owner: t, pool: pool, dir: dir, binary: binary, redis: redis, fixtures: map[string]string{"L1": token}, client: &http.Client{Timeout: 15 * time.Second}}
	write := func(name string, b []byte) {
		f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal("exclusive native file failed")
		}
		defer f.Close()
		if _, e = f.Write(b); e != nil {
			t.Fatal("native file write failed")
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("owned OIDC key generation failed")
	}
	write("oidc.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	write("old-licence.jwt", []byte(token))
	secretBytes := make([]byte, 48)
	if _, err = rand.Read(secretBytes); err != nil {
		t.Fatal("owned admin secret generation failed")
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{"sub": "d3638490-eada-4ad0-9e84-fc2c934d4e73", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "is_admin": true, "is_super_admin": true})
	input := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	h.admin = input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	cfg := map[string]any{"database": map[string]any{"mode": "external", "dsn": os.Getenv("R3_TEST_DSN")}, "redis": map[string]any{"addr": redis}, "auth": map[string]any{"admin_secret": secret, "signing_key_file": filepath.Join(dir, "oidc.pem")}, "license": map[string]any{"key_file": filepath.Join(dir, "old-licence.jwt"), "enforce_installation_binding": true}, "usage_reporting": map[string]any{"enabled": false}, "shield": map[string]any{"threat_feed": map[string]any{"enabled": false}}}
	b, _ := json.Marshal(cfg)
	write("base-config.json", b)
	startA := time.Now()
	a := h.start(t, 101)
	_, baseline := h.request(t, a, "GET", nil, h.admin)
	if baseline.HasBusinessEntitlement() || baseline.OrgLimit != 1 || baseline.CurrentOrgCount != 1 || baseline.FirstViolationAt != nil || baseline.AuthBlocked {
		t.Fatal("Community or grace baseline changed")
	}
	code, acceptedA := h.upload(t, a, "L1")
	if code != 200 || !acceptedA.HasBusinessEntitlement() || h.stored(t) != token {
		t.Fatal("paid upload did not persist before acknowledged admission")
	}
	startB := time.Now()
	second := h.start(t, 102)
	_, acceptedB := h.request(t, second, "GET", nil, h.admin)
	// R3 authority fingerprints include their state kind, not just JWT bytes.
	fingerprint := sha256.Sum256([]byte("licensed:" + token))
	fp := hex.EncodeToString(fingerprint[:])
	for _, s := range []State{acceptedA, acceptedB} {
		if !s.HasBusinessEntitlement() || s.TokenFingerprint != fp || s.ObservedAt.IsZero() || s.FirstViolationAt != nil || s.AuthBlocked {
			t.Fatal("both native replicas did not accept SQL paid authority")
		}
	}
	publish := func(p *r41Process, vct string) int {
		body, _ := json.Marshal(map[string]string{"display_name": "R42 fixture", "issuer_name": "Owned QA", "vct": vct, "issuer_endpoint": "https://issuer.example.invalid"})
		r, _ := http.NewRequest(http.MethodPost, p.base+"/api/v1/organizations/"+org+"/marketplace/listings", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+h.admin)
		r.Header.Set("Content-Type", "application/json")
		res, e := h.client.Do(r)
		if e != nil {
			t.Fatal("Marketplace request failed")
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	if publish(a, "urn:r42:before:a") != 201 || publish(second, "urn:r42:before:b") != 201 {
		t.Fatal("otherwise-authorized paid Marketplace positive failed")
	}
	t.Log("Official profile verified; SQL commit and two native admissions/Marketplace positives established; waiting for actual signed exp")
	for time.Now().Before(lic.ExpiresAt) {
		d := time.Until(lic.ExpiresAt)
		if d > time.Second {
			d = time.Second
		}
		time.Sleep(d)
	}
	queryAt := time.Now()
	if !queryAt.Before(startA.Add(checkInterval)) || !queryAt.Before(startB.Add(checkInterval)) {
		t.Fatal("expiry observation was not before both next periodic polls")
	}
	_, expiredA := h.request(t, a, "GET", nil, h.admin)
	_, expiredB := h.request(t, second, "GET", nil, h.admin)
	for i, s := range []State{expiredA, expiredB} {
		previous := []State{acceptedA, acceptedB}[i]
		if s.HasBusinessEntitlement() || s.Valid || s.Tier != "community" || s.OrgLimit != 1 || s.FirstViolationAt != nil || s.AuthBlocked || s.GracePeriodExpired || s.TokenFingerprint != fp || !s.ObservedAt.Equal(previous.ObservedAt) {
			t.Fatal("expiry did not remove paid authority without refresh or changed grace")
		}
	}
	if publish(a, "urn:r42:after:a") != 402 || publish(second, "urn:r42:after:b") != 402 {
		t.Fatal("expired Marketplace operation was not denied")
	}
	if h.stored(t) != token || pool.QueryRow(ctx, `SELECT count(*) FROM credential_marketplace_listings WHERE org_id=$1`, org).Scan(&count) != nil || count != 2 {
		t.Fatal("expired denial mutated SQL licence or created a listing")
	}
	if _, err = ParseLicenseToken(token); err == nil {
		t.Fatal("production verifier accepted expired token")
	}
	restarted := h.start(t, 103)
	_, afterRestart := h.request(t, restarted, "GET", nil, h.admin)
	if afterRestart.HasBusinessEntitlement() || afterRestart.OrgLimit != 1 || h.stored(t) != token || afterRestart.FirstViolationAt != nil {
		t.Fatal("expired SQL or old file restored paid rights on restart")
	}
	result := map[string]any{"runtime": "e6f4b2c6115b136483d5f868b33b075bba0275ec", "binary_sha256": hex.EncodeToString(bh[:]), "token_fingerprint": fp, "iat": claims.Iat, "nbf": claims.Nbf, "exp": claims.Exp, "query_at": queryAt.UTC(), "conservative_first_poll_a": startA.Add(checkInterval).UTC(), "conservative_first_poll_b": startB.Add(checkInterval).UTC(), "accepted_a": acceptedA, "accepted_b": acceptedB, "expired_a": expiredA, "expired_b": expiredB, "restart": afterRestart, "marketplace_before": []int{201, 201}, "marketplace_after": []int{402, 402}, "sql_token_unchanged": true, "grace_unchanged": true, "generation_visibility": "native public State has no generation field; unchanged ObservedAt and fingerprint prove no subsequent authority publication"}
	tokenHash := sha256.Sum256([]byte(token))
	result["token_fingerprint"] = hex.EncodeToString(tokenHash[:])
	result["sql_authority_fingerprint"] = fp
	encoded, _ := json.MarshalIndent(result, "", "  ")
	out := os.Getenv("R42_RESULT_FILE")
	if out == "" {
		t.Fatal("protected result file required")
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("exclusive result file failed")
	}
	defer f.Close()
	if _, err = fmt.Fprintln(f, string(encoded)); err != nil {
		t.Fatal("result write failed")
	}
}
