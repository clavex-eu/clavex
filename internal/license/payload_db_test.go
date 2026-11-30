package license

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func TestR4InvalidStoredLicencesRemainRestrictive(t *testing.T) {
	pool := ownedAuthorityPool(t)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{`{"tier":"business","org_limit":9999}`, `{"exp":null,"tier":"enterprise"}`, `{"exp":"invalid"}`, `{"exp":1e100}`, `{"exp":1999999999,"org_limit":9223372036854775808}`, `{"exp":1999999999,"tier":"business"}`} {
		token := independentFixture(t, key, `{"alg":"ES256"}`, payload)
		if !verifyIndependentFixture(&key.PublicKey, token) {
			t.Fatal("fixture not independently verified")
		}
		if _, err = pool.Exec(ctx, `UPDATE installation SET license_token=$1 WHERE id=1`, token); err != nil {
			t.Fatal("owned SQL fixture setup failed")
		}
		c := NewChecker(pool, nil, true)
		c.refresh(ctx)
		s := c.State()
		if s.Authority != "invalid" || s.Valid || s.HasBusinessEntitlement() || c.RawToken() != "" {
			t.Fatal("invalid stored credential acquired entitlement")
		}
		// These deliberately untrusted signatures exercise the actual SQL/production
		// verifier rejection boundary, NOT acceptance of a trusted missing-exp token.
		before := c.snapshot.Load()
		if c.Reload(ctx, token) == nil || c.snapshot.Load() != before {
			t.Fatal("invalid upload published state")
		}
		var unchanged bool
		if err = pool.QueryRow(ctx, `SELECT license_token=$1 FROM installation WHERE id=1`, token).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("invalid upload persisted")
		}
		encoded, err := json.Marshal(c.State())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), token) {
			t.Fatal("State exposed JWT")
		}
	}
	c := NewChecker(pool, nil, true)
	if err = c.Clear(ctx); err != nil {
		t.Fatal("final fixture clear failed")
	}
	var cleared bool
	if err = pool.QueryRow(ctx, `SELECT license_token=$1 FROM installation WHERE id=1`, clearedToken).Scan(&cleared); err != nil || !cleared {
		t.Fatal("R3 clear marker changed")
	}
}
