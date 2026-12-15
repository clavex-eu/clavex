package handler

import (
	"github.com/stretchr/testify/require"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A code issued before a global sign-out must not restore interactive authority.
func TestPendingInteractiveAuthorityAtSignout(t *testing.T) {
	f := newRestrictedLoginFixture(t, false)
	_, cookies := f.loginConfidential(t)
	request := func() url.Values {
		r := f.authorize(t, f.org, f.client.ClientID, "none", cookies...)
		require.Equal(t, 302, r.Code)
		u, err := url.Parse(r.Header().Get("Location"))
		require.NoError(t, err)
		return u.Query()
	}
	live := func() int {
		var n int
		require.NoError(t, f.pool.QueryRow(t.Context(), "SELECT count(*) FROM sessions.refresh_tokens WHERE org_id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now()", f.org.ID, f.user.ID).Scan(&n))
		return n
	}
	code := request().Get("code")
	require.NotEmpty(t, code)
	require.Equal(t, 1, live())
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHumanSessionTransitions$")
	cmd.Env = append(os.Environ(), "CLAVEX_TEST_SESSION_ORG="+f.org.ID.String(), "CLAVEX_TEST_SESSION_USER="+f.user.ID.String())
	require.NoError(t, cmd.Run())
	require.Equal(t, "login_required", request().Get("error"))
	require.Equal(t, 0, live())
	r := f.source(t, "/token", url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {"https://rp.example/callback"}, "code": {code}, "code_verifier": {strings.Repeat("v", 64)}})
	n := live()
	t.Logf("login PID %d signout PID %d. Active refresh before=1 after sign-out=0 after exchange=%d HTTP=%d", os.Getpid(), cmd.Process.Pid, n, r.Code)
	require.Equal(t, 0, n, "pending interactive grant must not restore refresh authority under proposed rule")
}
