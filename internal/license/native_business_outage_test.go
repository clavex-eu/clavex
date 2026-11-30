package license

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// Kept independently executable so outage injection never interrupts the
// separate real-ticker convergence run or shares its active native processes.
func TestR41NativeTrustedSQLOutage(t *testing.T) {
	h := r41NativeLab(t)
	a := h.start(t, 1)
	container := os.Getenv("R3_POSTGRES_CONTAINER")
	if container == "" {
		t.Skip("owned SQL container required")
	}
	defer func() { _ = exec.Command("docker", "unpause", container).Run() }()
	pause := func() {
		t.Helper()
		if exec.Command("docker", "pause", container).Run() != nil {
			t.Fatal("owned SQL pause failed")
		}
	}
	resume := func() {
		t.Helper()
		if exec.Command("docker", "unpause", container).Run() != nil {
			t.Fatal("owned SQL resume failed")
		}
	}
	t.Run("AcceptedBusinessCannotBeReplacedOnSQLFailure", func(t *testing.T) {
		code, s := h.upload(t, a, "L1")
		if code != 200 || !s.HasBusinessEntitlement() {
			t.Fatal("official Business setup failed")
		}
		fingerprint := s.TokenFingerprint
		// Prime the existing middleware request path before the intentional outage.
		h.request(t, a, "GET", nil, h.admin)
		pause()
		before := time.Now()
		code, _ = h.upload(t, a, "L2")
		resume()
		if code != 503 || time.Since(before) > 14*time.Second {
			t.Fatal("failed SQL write reported acceptance or exceeded bounded mutation budget")
		}
		_, s = h.request(t, a, "GET", nil, h.admin)
		if !s.Stale || !s.HasBusinessEntitlement() || s.TokenFingerprint != fingerprint || s.Tier != "business" || h.stored(t) != h.fixtures["L1"] {
			t.Fatal("failed write replaced accepted signed Business state")
		}
	})
	t.Run("ConfirmedClearCannotRegainPaidStateOnFailure", func(t *testing.T) {
		code, s := h.request(t, a, "DELETE", nil, h.admin)
		if code != 200 || s.HasBusinessEntitlement() || h.stored(t) != clearedToken {
			t.Fatal("confirmed clear failed")
		}
		h.request(t, a, "GET", nil, h.admin)
		pause()
		code, _ = h.upload(t, a, "L1")
		resume()
		if code != 503 {
			t.Fatal("failed SQL upload reported success")
		}
		_, s = h.request(t, a, "GET", nil, h.admin)
		if !s.Stale || s.Authority != "cleared" || s.HasBusinessEntitlement() || h.stored(t) != clearedToken {
			t.Fatal("SQL failure resurrected cleared paid authority")
		}
		code, s = h.request(t, a, "DELETE", nil, h.admin)
		if code != 200 || s.Stale || s.HasBusinessEntitlement() {
			t.Fatal("successful recovery did not retain SQL clear")
		}
	})
}
