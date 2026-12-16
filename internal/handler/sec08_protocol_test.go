package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/clavex-eu/clavex/internal/cie"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/labstack/echo/v4"
)

func TestSEC08CIEExchange(t *testing.T) {
	// RFC 7636 Appendix B, public test vector.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	const redirect = "https://rp.example.invalid/callback"
	start, computed := cie.BuildAuthzURL("preproduction", "lab", redirect, "state", "nonce", verifier)
	u, err := url.Parse(start)
	if err != nil || computed != challenge || u.Query().Get("code_challenge") != challenge || u.Query().Get("code_challenge_method") != "S256" || oidc.VerifyPKCE(challenge, verifier) != nil {
		t.Fatal("S256 contract")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.PostFormValue("code_verifier") != verifier || r.PostFormValue("redirect_uri") != redirect || r.PostFormValue("client_id") != "lab" {
			t.Error("wrong token form")
		}
		fmt.Fprint(w, "{}")
	}))
	defer srv.Close()
	prev := upstreamHTTPClient
	SetUpstreamHTTPClient(srv.Client())
	defer SetUpstreamHTTPClient(prev)
	if _, err := exchangeCIECode(t.Context(), srv.URL, "lab", "", "fixture", redirect, verifier); err != nil {
		t.Fatal(err)
	}
	if _, err := exchangeCIECode(t.Context(), srv.URL, "lab", "", "fixture", redirect, ""); err == nil {
		t.Fatal("missing verifier accepted")
	}
}

func TestSEC08Origin(t *testing.T) {
	for _, tc := range []struct{ peer, base, want string }{
		{"192.0.2.1:443", "", "http://direct.invalid"},
		{"192.0.2.2:443", "", "https://edge.invalid"},
		{"192.0.2.2:443", "https://configured.invalid/", "https://configured.invalid"},
	} {
		cfg := new(config.Config)
		cfg.HTTP.TrustedProxies = []string{"192.0.2.2/32"}
		cfg.Auth.IssuerBase = tc.base
		h := &OIDCHandler{cfg: cfg}
		req := httptest.NewRequest("GET", "http://direct.invalid/path", nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("X-Forwarded-Host", "edge.invalid")
		req.Header.Set("X-Forwarded-Proto", "https")
		c := echo.New().NewContext(req, httptest.NewRecorder())
		if h.IssuerFromRequest(c, "lab") != tc.want+"/lab" || h.htuFromEcho(c) != tc.want+"/path" {
			t.Errorf("origin mismatch for %v", tc)
		}
	}
}
