package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
)

var rpLogoutPage = template.Must(template.New("rp-logout").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Confirm sign out</title></head>
<body><h1>Sign out of Clavex?</h1><form method="post" action="{{.Action}}">
<input type="hidden" name="client_id" value="{{.Client}}">
<input type="hidden" name="post_logout_redirect_uri" value="{{.Redirect}}">
<input type="hidden" name="state" value="{{.State}}">
<input type="hidden" name="confirmation" value="{{.Confirmation}}">
<button type="submit">Sign out</button></form></body></html>`))

type rpLogoutIntent struct {
	Action, Client, Redirect, State, Confirmation string
}

func (i rpLogoutIntent) binding(org, sessionID, cookieName string) [sha256.Size]byte {
	payload, _ := json.Marshal([]string{org, sessionID, cookieName, i.Client, i.Redirect, i.State})
	return sha256.Sum256(payload)
}

func (h *OIDCHandler) confirmRPLogout(c echo.Context, clientID string) error {
	ctx := c.Request().Context()
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "origin")
	c.Response().Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	req := c.Request()
	form := req.URL.Query()
	post := req.Method == http.MethodPost
	if post {
		if req.URL.RawQuery != "" {
			return echo.ErrBadRequest
		}
		req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 16<<10)
		if err := req.ParseForm(); err != nil {
			return echo.ErrBadRequest
		}
		form = req.PostForm
	}
	for _, k := range []string{"client_id", "id_token_hint", "post_logout_redirect_uri", "state", "confirmation"} {
		if len(form[k]) > 1 {
			return echo.ErrBadRequest
		}
	}
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || org == nil || !org.IsActive {
		return echo.ErrForbidden
	}
	client, err := h.clients.GetForOrg(ctx, clientID, org.ID)
	if err != nil || client == nil || !client.IsActive || form.Get("client_id") != clientID {
		return echo.ErrForbidden
	}
	action := "/" + url.PathEscape(org.Slug) + "/logout"
	intent := rpLogoutIntent{Action: action, Client: clientID, Redirect: form.Get("post_logout_redirect_uri"), State: form.Get("state"), Confirmation: form.Get("confirmation")}
	var target *url.URL
	if intent.Redirect != "" {
		target, err = url.Parse(intent.Redirect)
		if err != nil || !target.IsAbs() || target.Fragment != "" || target.User != nil ||
			(target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" ||
			!slices.Contains(client.PostLogoutRedirectURIs, intent.Redirect) {
			return echo.ErrBadRequest
		}
	}
	issuer, err := url.Parse(h.issuerFromRequest(c, org.Slug))
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" {
		return echo.ErrForbidden
	}
	canonical := issuer.Scheme + "://" + issuer.Host
	if req.Host != issuer.Host {
		return echo.ErrForbidden
	}
	var hintedUser string
	if raw := form.Get("id_token_hint"); raw != "" {
		tc, err := h.verificationTC(ctx, issuer.String(), org.Slug)
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		hint, err := tc.ParseTrustedIDToken(raw)
		if err != nil || len(hint.Audience()) != 1 || hint.Audience()[0] != clientID || hint.Subject() == "" {
			return echo.ErrBadRequest
		}
		hintedUser = hint.Subject()
	}
	if post && req.Header.Get("Origin") != canonical {
		if intent.Confirmation != "" {
			return echo.ErrForbidden
		}
		q := url.Values{"client_id": {clientID}}
		if intent.Redirect != "" {
			q.Set("post_logout_redirect_uri", intent.Redirect)
		}
		if intent.State != "" {
			q.Set("state", intent.State)
		}
		return c.Redirect(http.StatusSeeOther, action+"?"+q.Encode())
	}

	// Select one tenant-bound session. The SPID reuse cookie is scoped to
	// the explicitly configured provider and pair of registered clients.
	name, sessionID, subject := "", "", ""
	if !client.SessionIsolation && h.spidReuse.allows(org.ID.String(), clientID) {
		if ck, err := c.Cookie(spidReuseCookie); err == nil {
			spidSession, err := h.store.GetSPIDBrowserSession(ctx, ck.Value)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
			if spidSession != nil && spidSession.OrgID == org.ID.String() &&
				h.spidReuse.allows(spidSession.OrgID, spidSession.ClientID) && spidSession.Provider == h.spidReuse.Provider {
				name, sessionID, subject = spidReuseCookie, spidSession.ID, spidSession.UserID
			}
		}
	}
	if sessionID == "" {
		name = ssoCookie
		if client.SessionIsolation {
			name = isolatedCookieName(clientID)
		}
		if ck, err := c.Cookie(name); err == nil {
			sso, err := h.store.GetSSOSession(ctx, ck.Value)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
			if sso != nil && sso.OrgID == org.ID.String() && sso.OrgSlug == org.Slug &&
				(client.SessionIsolation && sso.ClientID == clientID || !client.SessionIsolation && sso.ClientID == "") {
				sessionID, subject = sso.ID, sso.UserID
			}
		}
	}
	if sessionID == "" {
		return c.JSON(http.StatusOK, map[string]string{"message": "no local session"})
	}
	if hintedUser != "" && subject != hintedUser {
		return echo.ErrForbidden
	}
	binding := intent.binding(org.ID.String(), sessionID, name)
	if !post {
		intent.Confirmation = rand.Text()
		saved, e := h.rdb.SetNX(ctx, "clavex:rp_logout:"+intent.Confirmation, binding[:], 2*time.Minute).Result()
		if e != nil || !saved {
			return echo.ErrServiceUnavailable
		}
		c.Response().Header().Set("Content-Type", "text/html; charset=utf-8")
		return rpLogoutPage.Execute(c.Response().Writer, intent)
	}
	if len(intent.Confirmation) != 26 || strings.ContainsFunc(intent.Confirmation, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7') }) {
		return echo.ErrForbidden
	}
	proof, e := h.rdb.GetDel(ctx, "clavex:rp_logout:"+intent.Confirmation).Bytes()
	if e != nil || subtle.ConstantTimeCompare(proof, binding[:]) != 1 {
		return echo.ErrForbidden
	}
	if name == spidReuseCookie {
		err = h.store.DeleteSPIDBrowserSession(ctx, sessionID)
	} else {
		err = h.store.DeleteSSOSession(ctx, sessionID)
	}
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	c.SetCookie(&http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if name == ssoCookie {
		c.SetCookie(&http.Cookie{Name: bsCookie, Path: "/", MaxAge: -1, Secure: true, SameSite: http.SameSiteNoneMode})
	}
	if target != nil {
		if intent.State != "" {
			q := target.Query()
			q.Set("state", intent.State)
			target.RawQuery = q.Encode()
		}
		return c.Redirect(http.StatusFound, target.String())
	}
	return c.JSON(http.StatusOK, map[string]string{"message": "local session logged out"})
}
