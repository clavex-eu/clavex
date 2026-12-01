package delegation

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Intent requires an actually issued authorization-code parent for bootstrap.
// Used-code provenance is retained by the existing AS. Refreshed parents are
// accepted at runtime, not used to fake new authentication after recovery.
type Intent struct {
	ID                  uuid.UUID  `json:"id"`
	BindingID           uuid.UUID  `json:"binding_id"`
	Version             int        `json:"version"`
	Parent              Parent     `json:"parent"`
	SourceAuthorization uuid.UUID  `json:"source_authorization"`
	Scope               string     `json:"scope"`
	GrantExpires        time.Time  `json:"grant_expires"`
	ExpiresAt           time.Time  `json:"expires_at"`
	GrantID             *uuid.UUID `json:"grant_id,omitempty"`
}

func (t *Tx) NewIntent(b Binding, p Parent, scope string, duration int) (Intent, error) {
	var i Intent
	if e := t.ParentAuthority(p); e != nil {
		return i, e
	}
	if e := t.Live(b); e != nil {
		return i, e
	}
	if e := t.User(p.Subject, b.SourceOrg); e != nil {
		return i, e
	}
	scope, e := Narrow(scope, strings.Fields(p.Scope), b.Spec.Scopes)
	if e != nil {
		return i, e
	}
	if !p.ExpiresAt.After(time.Now()) || p.IssuedAt.Before(t.gate.NotBefore) || duration < 1 || duration > b.Spec.MaxGrantTTL {
		return i, ErrDenied
	}
	var ac uuid.UUID
	e = t.QueryRow(t.ctx, `SELECT id FROM sessions.authorization_codes WHERE org_id=$1 AND client_id=$2 AND user_id=$3 AND access_token_jti=$4 AND used_at IS NOT NULL AND auth_time >= $5 AND created_at >= $6 AND ($7='' OR (dpop_jkt=$7 AND pkce_method='S256' AND pkce_challenge IS NOT NULL AND pkce_challenge<>'')) FOR SHARE`, b.SourceOrg, b.Spec.SourceClient, p.Subject, p.JTI, t.gate.NotBefore.Unix(), t.gate.NotBefore, p.JKT).Scan(&ac)
	if e != nil {
		return i, e
	}
	now := time.Now().Truncate(time.Second)
	i = Intent{ID: uuid.New(), BindingID: b.ID, Version: b.Version, Parent: p, SourceAuthorization: ac, Scope: scope, GrantExpires: Deadline(now.Add(time.Duration(duration)*time.Second), b.Spec.ExpiresAt), ExpiresAt: Deadline(now.Add(300*time.Second), p.ExpiresAt)}
	data, e := json.Marshal(i)
	if e != nil {
		return i, e
	}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_intents(id,binding_id,version,data,epoch,expires_at) VALUES($1,$2,$3,$4,$5,$6)`, i.ID, b.ID, b.Version, data, t.gate.Epoch, i.ExpiresAt)
	if e != nil {
		return i, e
	}
	e = t.Event("consent.intent", b.ID, b.Spec.SourceClient, map[string]any{"intent": i.ID, "subject": p.Subject})
	return i, e
}
func (t *Tx) Intent(id uuid.UUID) (Intent, error) {
	var i Intent
	var data []byte
	var epoch string
	var grant *uuid.UUID
	var revoked bool
	e := t.QueryRow(t.ctx, `SELECT data,epoch,grant_id,revoked FROM identity.delegation_intents WHERE id=$1 AND expires_at>clock_timestamp() FOR UPDATE`, id).Scan(&data, &epoch, &grant, &revoked)
	if e != nil {
		return i, e
	}
	if epoch != t.gate.Epoch || revoked || json.Unmarshal(data, &i) != nil {
		return i, ErrDenied
	}
	i.GrantID = grant
	return i, nil
}
func (t *Tx) Challenge(id uuid.UUID, challenge string) error {
	_, e := t.Exec(t.ctx, `UPDATE identity.delegation_intents SET csrf_hash=$2 WHERE id=$1 AND grant_id IS NULL AND NOT revoked`, id, Hash(challenge))
	return e
}
func (t *Tx) Consent(b Binding, i Intent, user uuid.UUID, challenge string, approve bool, authTime int64) (Grant, error) {
	var g Grant
	if e := t.Live(b); e != nil {
		return g, e
	}
	if i.Version != b.Version || i.Parent.Subject != user || i.GrantID != nil || authTime < t.gate.NotBefore.Unix() {
		return g, ErrDenied
	}
	if e := t.User(user, b.SourceOrg); e != nil {
		return g, e
	}
	var csrf string
	e := t.QueryRow(t.ctx, `SELECT csrf_hash FROM identity.delegation_intents WHERE id=$1 FOR UPDATE`, i.ID).Scan(&csrf)
	if e != nil {
		return g, e
	}
	if challenge == "" || csrf != Hash(challenge) {
		return g, ErrDenied
	}
	if !approve {
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_intents SET revoked=true,csrf_hash=NULL WHERE id=$1`, i.ID)
		if e != nil {
			return g, e
		}
		return g, t.Event("consent.denied", b.ID, user.String(), map[string]any{"intent": i.ID})
	}
	consentID := uuid.New()
	g = Grant{SourceJKT: i.Parent.JKT, ProfileVersion: 1, AuthorityMode: FreshParent, AuthorizationBasis: UserConsent, ID: uuid.New(), ConsentID: &consentID, BindingID: b.ID, Version: b.Version, Subject: user, Scopes: i.Scope, ExpiresAt: i.GrantExpires, SourceAuthorization: i.SourceAuthorization}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_consents(id,binding_id,version,subject,scopes,expires_at,epoch,authorization_basis,evidence) VALUES($1,$2,$3,$4,$5,$6,$7,'user_consent',$8)`, g.ConsentID, b.ID, b.Version, user, g.Scopes, g.ExpiresAt, t.gate.Epoch, map[string]any{"intent": i.ID, "auth_time": authTime, "source_jkt": g.SourceJKT})
	if e != nil {
		return g, e
	}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_grants(id,consent_id,binding_id,version,subject,scopes,expires_at,source_authorization,authority_mode,epoch,profile_version,authorization_basis) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'fresh_parent',$9,1,'user_consent')`, g.ID, g.ConsentID, b.ID, b.Version, user, g.Scopes, g.ExpiresAt, g.SourceAuthorization, t.gate.Epoch)
	if e != nil {
		return g, e
	}
	_, e = t.Exec(t.ctx, `UPDATE identity.delegation_intents SET grant_id=$2,csrf_hash=NULL WHERE id=$1`, i.ID, g.ID)
	if e != nil {
		return g, e
	}
	return g, t.Event("consent.approved", b.ID, user.String(), g)
}
func (t *Tx) Grant(id uuid.UUID, b Binding) (Grant, error) {
	var g Grant
	e := t.QueryRow(t.ctx, `SELECT h.id,h.consent_id,h.binding_id,h.version,h.subject,h.scopes,LEAST(h.expires_at,g.expires_at),h.source_authorization,h.profile_version,h.authority_mode,h.authorization_basis,COALESCE(g.evidence->>'source_jkt','')
 FROM identity.delegation_grants h JOIN identity.delegation_consents g ON h.consent_id=g.id WHERE h.id=$1 AND h.binding_id=$2 AND h.version=$3 AND g.version=$3 AND h.epoch=$4 AND g.epoch=$4 AND h.revoked_at IS NULL AND g.revoked_at IS NULL AND h.expires_at>clock_timestamp() AND g.expires_at>clock_timestamp() AND h.authority_mode='fresh_parent' AND h.profile_version=1 AND h.authorization_basis='user_consent' AND g.authorization_basis='user_consent' FOR UPDATE OF h,g`, id, b.ID, b.Version, t.gate.Epoch).Scan(&g.ID, &g.ConsentID, &g.BindingID, &g.Version, &g.Subject, &g.Scopes, &g.ExpiresAt, &g.SourceAuthorization, &g.ProfileVersion, &g.AuthorityMode, &g.AuthorizationBasis, &g.SourceJKT)
	if e != nil {
		return g, e
	}
	if (b.Spec.SourceProfile == PublicDPoP) != (g.SourceJKT != "") {
		return g, ErrDenied
	}
	t.Audit["subject"] = g.Subject
	t.Audit["grant_id"] = g.ID
	e = t.User(g.Subject, b.SourceOrg)
	return g, e
}
func (t *Tx) RevokeGrant(b Binding, id, user uuid.UUID, kind string) error {
	g, e := t.Grant(id, b)
	if e != nil {
		return e
	}
	if user != g.Subject {
		return ErrDenied
	}
	_, e = t.Exec(t.ctx, `UPDATE identity.delegation_grants SET revoked_at=NOW() WHERE id=$1`, id)
	if e != nil {
		return e
	}
	if kind == "consent" {
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_consents SET revoked_at=NOW() WHERE id=$1`, g.ConsentID)
		if e != nil {
			return e
		}
	}
	return t.Event(kind+".revoked", b.ID, user.String(), map[string]any{"grant": id})
}
