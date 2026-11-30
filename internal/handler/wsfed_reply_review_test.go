package handler

import (
	"testing"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
)

// Supersedes R5B characterization; the original comparator and evidence remain
// pinned in 771bfad1. These assertions enforce registered endpoint authorization.
func TestWSFedRegisteredReply(t *testing.T) {
	registered := "https://rp.example.invalid/callback?binding=one"
	for _, tc := range []struct {
		name, candidate string
		allowed         []string
		want            bool
	}{
		{"exact", registered, []string{registered}, true},
		{"host and scheme case", "HTTPS://RP.EXAMPLE.INVALID/callback?binding=one", []string{registered}, true},
		{"default HTTPS port", "https://rp.example.invalid:443/callback?binding=one", []string{registered}, true},
		{"explicit HTTP", "http://rp.example.invalid/callback", []string{"http://rp.example.invalid:80/callback"}, true},
		{"IPv6", "https://[::1]:443/callback", []string{"https://[::1]/callback"}, true},
		{"alternate endpoint", "https://rp.example.invalid/other", []string{registered, "https://rp.example.invalid/other"}, true},
		{"unknown host", "https://other.example.invalid/callback?binding=one", []string{registered}, false},
		{"different port", "https://rp.example.invalid:8443/callback?binding=one", []string{registered}, false},
		{"scheme mismatch", "http://rp.example.invalid/callback?binding=one", []string{registered}, false},
		{"adjacent path", "https://rp.example.invalid/callback/additional", []string{"https://rp.example.invalid/callback"}, false},
		{"path case", "https://rp.example.invalid/CALLBACK?binding=one", []string{registered}, false},
		{"query extension", registered + "&extra=one", []string{registered}, false},
		{"query missing", "https://rp.example.invalid/callback", []string{registered}, false},
		{"query case", "https://rp.example.invalid/callback?binding=ONE", []string{registered}, false},
		{"fragment", registered + "#section", []string{registered + "#section"}, false},
		{"empty fragment", registered + "#", []string{registered + "#"}, false},
		{"empty list", registered, nil, false},
		{"empty request", "", []string{registered}, false},
		{"userinfo", "https://user@rp.example.invalid/callback", []string{"https://user@rp.example.invalid/callback"}, false},
		{"relative", "/callback", []string{"/callback"}, false},
		{"opaque", "https:callback", []string{"https:callback"}, false},
		{"unsupported scheme", "javascript:example", []string{"javascript:example"}, false},
		{"invalid escape", "https://rp.example.invalid/%xx", []string{"https://rp.example.invalid/%xx"}, false},
		{"invalid query escape", "https://rp.example.invalid/callback?x=%xx", []string{"https://rp.example.invalid/callback?x=%xx"}, false},
		{"bad port", "https://rp.example.invalid:invalid/callback", []string{registered}, false},
		{"empty port", "https://rp.example.invalid:/callback", []string{"https://rp.example.invalid:/callback"}, false},
		{"port overflow", "https://rp.example.invalid:99999/callback", []string{"https://rp.example.invalid:99999/callback"}, false},
		{"zero port", "https://rp.example.invalid:0/callback", []string{"https://rp.example.invalid:0/callback"}, false},
		{"whitespace", "https://rp.example.invalid/call back", []string{"https://rp.example.invalid/call back"}, false},
		{"control", "https://rp.example.invalid/callback\n", []string{registered}, false},
		{"backslash", "https://rp.example.invalid/\\callback", []string{"https://rp.example.invalid/\\callback"}, false},
		{"encoded path exact", "https://rp.example.invalid/call%62ack", []string{"https://rp.example.invalid/call%62ack"}, true},
		{"no path decoding", "https://rp.example.invalid/call%62ack", []string{"https://rp.example.invalid/callback"}, false},
		{"empty query distinct", "https://rp.example.invalid/callback?", []string{"https://rp.example.invalid/callback"}, false},
		{"malformed registry", registered, []string{"%broken", "", "https:"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAllowedWreply(tc.candidate, tc.allowed); got != tc.want {
				t.Fatalf("registered reply decision=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestWSFedSessionTenant(t *testing.T) {
	org := uuid.New()
	id := "owned-session"
	good := session.SSOSession{ID: id, OrgID: org.String(), OrgSlug: "owned"}
	if !wsfedSessionTenant(&good, id, org, "owned") {
		t.Fatal("valid tenant binding rejected")
	}
	for _, tc := range []struct {
		name   string
		s      *session.SSOSession
		cookie string
	}{
		{"missing", nil, id}, {"wrong key", &good, "different"},
		{"wrong tenant", &session.SSOSession{ID: id, OrgID: uuid.NewString(), OrgSlug: "owned"}, id},
		{"missing tenant", &session.SSOSession{ID: id, OrgSlug: "owned"}, id},
		{"wrong slug", &session.SSOSession{ID: id, OrgID: org.String(), OrgSlug: "different"}, id},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if wsfedSessionTenant(tc.s, tc.cookie, org, "owned") {
				t.Fatal("invalid tenant binding accepted")
			}
		})
	}
}
