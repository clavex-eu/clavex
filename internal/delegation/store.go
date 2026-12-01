package delegation

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	Pool     *pgxpool.Pool
	GatePath string
}
type Tx struct {
	// Optional additive authentication metadata; never an authorization input.
	AuthenticationAudit map[string]any
	pgx.Tx
	ctx            context.Context
	gate           Gate
	requestID      string
	Audit          map[string]any
	commitNotAfter time.Time
	operationKind  string
	owner          string
	effectBinding  uuid.UUID
	effectDigest   string
}

// Transaction returns no result until commit succeeds. In particular an
// ambiguous commit never releases a signed token. Reusing the same operation
// ID is rejected by the durable unique ledger, never replayed as new authority.
func (s Store) Transaction(ctx context.Context, g Gate, requestID string, run func(*Tx) error) error {
	if s.Pool == nil || !g.Enabled {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck // safe after commit
	if _, e = tx.Exec(ctx, `SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='8s'; SET LOCAL idle_in_transaction_session_timeout='10s'`); e != nil {
		return e
	}
	var ignored any
	if e = tx.QueryRow(ctx, `SELECT identity.delegation_begin($1,$2,$3,$4,$5,$6)`, g.InstallationID, g.Lineage, g.Epoch, requestID, "delegation", time.Now().Add(9*time.Second)).Scan(&ignored); e != nil {
		return e
	}
	// Lock order: installation fence -> source authority -> trust/P/G/H/proof.
	// Revocation takes the incompatible source lock and never takes trust locks.
	if _, e = tx.Exec(ctx, `SELECT identity.delegation_source_guard()`); e != nil {
		return e
	}
	t := &Tx{Tx: tx, ctx: ctx, gate: g, requestID: requestID, Audit: map[string]any{}, operationKind: "read", owner: "authenticated-read"}
	if e = run(t); e != nil {
		return e
	}
	if !t.commitNotAfter.IsZero() && !t.commitNotAfter.After(time.Now()) {
		return ErrDenied
	}
	// Finalisation and deferred sink checks remain inside this transaction.
	// Exact epoch is locked until commit; rollback to a savepoint before begin
	// loses the operation capability and subsequent sink writes are rejected.
	deadline := time.Now().Add(time.Second)
	if !t.commitNotAfter.IsZero() {
		deadline = t.commitNotAfter
	}
	snapshot, e := json.Marshal(t.Audit)
	if e != nil {
		return e
	}
	digest := Hash(t.effectBinding.String() + "\x00" + g.Lineage.String() + "\x00" + g.Epoch + "\x00" + t.operationKind + "\x00" + t.effectDigest + "\x00" + string(snapshot))
	if _, e = tx.Exec(ctx, `SELECT identity.delegation_finish($1,$2,$3)`, t.owner, digest, deadline); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// BoundCommit requires the source/proof/output authority to remain live at commit.
func (t *Tx) BoundCommit(end time.Time) {
	if t.commitNotAfter.IsZero() || end.Before(t.commitNotAfter) {
		t.commitNotAfter = end
	}
}
func (t *Tx) Event(action string, binding uuid.UUID, actor string, metadata any) error {
	t.operationKind = action
	t.owner = actor
	t.effectBinding = binding
	b, e := json.Marshal(metadata)
	if e != nil {
		return e
	}
	if t.AuthenticationAudit != nil {
		var object map[string]any
		if json.Unmarshal(b, &object) != nil || object == nil {
			object = map[string]any{"details": metadata}
		}
		object["authentication_v1"] = t.AuthenticationAudit
		b, e = json.Marshal(object)
		if e != nil {
			return e
		}
	}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_events(request_id,binding_id,action,actor,metadata,epoch) VALUES($1,$2,$3,$4,$5,$6)`, t.requestID, binding, action, actor, b, t.gate.Epoch)
	return e
}
func (t *Tx) Binding(id uuid.UUID) (Binding, error) {
	var b Binding
	// All delegation mutations and legacy trust revocation lock the directional
	// container before its bindings, avoiding opposite-order lock cycles.
	var trustID uuid.UUID
	if e := t.QueryRow(t.ctx, `SELECT id FROM identity.cross_org_trusts WHERE id=(SELECT trust_id FROM identity.delegation_bindings WHERE id=$1) FOR UPDATE`, id).Scan(&trustID); e != nil {
		return b, e
	}
	var spec []byte
	e := t.QueryRow(t.ctx, `SELECT b.id,b.trust_id,tr.source_org_id,tr.target_org_id,b.version,b.epoch,b.revoked,v.spec,v.approved_a,v.approved_b,tr.is_active
 FROM identity.delegation_bindings b JOIN identity.cross_org_trusts tr ON tr.id=b.trust_id
 JOIN identity.delegation_binding_versions v ON v.binding_id=b.id AND v.version=b.version WHERE b.id=$1 FOR UPDATE OF b,v`, id).Scan(&b.ID, &b.TrustID, &b.SourceOrg, &b.TargetOrg, &b.Version, &b.Epoch, &b.Revoked, &spec, &b.ApprovedA, &b.ApprovedB, &b.TrustActive)
	if e != nil {
		return b, e
	}
	if json.Unmarshal(spec, &b.Spec) != nil {
		return b, ErrDenied
	}
	t.Audit["source_org"] = b.SourceOrg
	t.Audit["target_org"] = b.TargetOrg
	t.Audit["binding_id"] = b.ID
	t.Audit["version"] = b.Version
	t.Audit["source_client"] = b.Spec.SourceClient
	t.Audit["actor_client"] = b.Spec.ActorClient
	t.Audit["resource"] = b.Spec.Resource
	return b, nil
}
func (t *Tx) Pair(trustID uuid.UUID) (uuid.UUID, uuid.UUID, bool, error) {
	var a, b uuid.UUID
	var active bool
	e := t.QueryRow(t.ctx, `SELECT source_org_id,target_org_id,is_active FROM identity.cross_org_trusts WHERE id=$1 FOR UPDATE`, trustID).Scan(&a, &b, &active)
	return a, b, active, e
}
func (t *Tx) CreateBinding(org, trustID uuid.UUID, spec Spec, actor string) (Binding, error) {
	var b Binding
	if e := spec.Validate(); e != nil {
		return b, e
	}
	a, z, active, e := t.Pair(trustID)
	if e != nil {
		return b, e
	}
	if org != a || (!active && !spec.ReactivateRelation) || (active && spec.ReactivateRelation) {
		return b, ErrDenied
	}
	b = Binding{TrustActive: active, ID: uuid.New(), TrustID: trustID, SourceOrg: a, TargetOrg: z, Version: 1, Epoch: t.gate.Epoch, Spec: spec}
	if e = t.Clients(b); e != nil {
		return b, e
	}
	data, e := json.Marshal(spec)
	if e != nil {
		return b, e
	}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_bindings(id,trust_id,version,epoch) VALUES($1,$2,1,$3)`, b.ID, trustID, t.gate.Epoch)
	if e != nil {
		return b, e
	}
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_binding_versions(binding_id,version,spec,created_by) VALUES($1,1,$2,$3)`, b.ID, data, actor)
	if e != nil {
		return b, e
	}
	e = t.Event("binding.proposed", b.ID, actor, spec)
	return b, e
}

// Change serialises content updates, approvals and revocations on the same
// parent row. History is append-only; reactivation must create a new version.
func (t *Tx) Change(org, id uuid.UUID, version int, action, actor string, spec *Spec) (Binding, error) {
	b, e := t.Binding(id)
	if e != nil {
		return b, e
	}
	if org != b.SourceOrg && org != b.TargetOrg {
		return b, ErrDenied
	}
	if version != b.Version {
		return b, ErrConflict
	}
	switch action {
	case "update", "reactivate":
		if action == "reactivate" {
			if b.TrustActive || spec == nil {
				return b, ErrDenied
			}
			spec.ReactivateRelation = true
		} else if spec != nil && spec.ReactivateRelation {
			return b, ErrDenied
		}
		if org != b.SourceOrg || spec == nil {
			return b, ErrDenied
		}
		if e = spec.Validate(); e != nil {
			return b, e
		}
		b.Spec = *spec
		if e = t.Clients(b); e != nil {
			return b, e
		}
		data, err := json.Marshal(spec)
		if err != nil {
			return b, err
		}
		b.Version++
		b.Epoch = t.gate.Epoch
		b.Revoked = false
		b.ApprovedA = false
		b.ApprovedB = false
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_bindings SET version=$2,epoch=$3,revoked=false WHERE id=$1`, id, b.Version, b.Epoch)
		if e != nil {
			return b, e
		}
		_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_binding_versions(binding_id,version,spec,created_by) VALUES($1,$2,$3,$4)`, id, b.Version, data, actor)
	case "approve":
		if b.Revoked || b.Epoch != t.gate.Epoch {
			return b, ErrDenied
		}
		if e = b.Spec.Validate(); e != nil {
			return b, e
		}
		if e = t.Clients(b); e != nil {
			return b, e
		}
		// Parameterised booleans select the tenant's own approval only.
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_binding_versions SET approved_a=approved_a OR $3,approved_b=approved_b OR $4 WHERE binding_id=$1 AND version=$2`, id, b.Version, org == b.SourceOrg, org == b.TargetOrg)
		if org == b.SourceOrg {
			b.ApprovedA = true
		} else {
			b.ApprovedB = true
		}
	case "revoke":
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_bindings SET revoked=true WHERE id=$1`, id)
		b.Revoked = true
	default:
		return b, ErrDenied
	}
	if e != nil {
		return b, e
	}
	if action == "approve" && !b.TrustActive && b.Spec.ReactivateRelation && b.ApprovedA && b.ApprovedB {
		// Old authorisations must not resurrect with the directional container.
		_, e = t.Exec(t.ctx, `UPDATE identity.delegation_bindings SET revoked=true WHERE trust_id=$1 AND id<>$2`, b.TrustID, b.ID)
		if e != nil {
			return b, e
		}
		_, e = t.Exec(t.ctx, `UPDATE identity.cross_org_trusts SET is_active=true WHERE id=$1`, b.TrustID)
		if e != nil {
			return b, e
		}
		b.TrustActive = true
	}
	e = t.Event("binding."+action, id, actor, b)
	return b, e
}
func (t *Tx) client(id string, org uuid.UUID, public bool) (scopes, audiences, grants []string, err error) {
	var method string
	var active, dpop, mtls bool
	err = t.QueryRow(t.ctx, `SELECT scopes,allowed_audiences,grant_types,token_endpoint_auth_method,is_active,dpop_bound_access_tokens,tls_client_certificate_bound_access_tokens FROM identity.oidc_clients WHERE client_id=$1 AND org_id=$2 FOR SHARE`, id, org).Scan(&scopes, &audiences, &grants, &method, &active, &dpop, &mtls)
	allowed := (method == "private_key_jwt" || method == "tls_client_auth") && !dpop && !mtls
	if public {
		allowed = method == "none" && dpop && !mtls
	}
	if err == nil && (!active || !allowed) {
		err = ErrDenied
	}
	return
}

// Clients resolves all ownership locally, never from an untrusted JWT org_id.
func (t *Tx) Clients(b Binding) error {
	var allowed, scopes []string
	var ttl *int
	var mfa bool
	if e := t.QueryRow(t.ctx, `SELECT allowed_client_ids,allowed_scopes,max_token_ttl,require_mfa FROM identity.cross_org_trusts WHERE id=$1`, b.TrustID).Scan(&allowed, &scopes, &ttl, &mfa); e != nil {
		return e
	}
	if !slices.Contains(allowed, b.Spec.ActorClient) || (ttl != nil && (b.Spec.MaxTokenTTL > *ttl || *ttl < 1)) || (mfa && !b.Spec.RequireMFA) {
		return ErrDenied
	}
	if len(scopes) > 0 {
		if _, e := Narrow(strings.Join(b.Spec.Scopes, " "), scopes); e != nil {
			return e
		}
	}

	for _, id := range []uuid.UUID{b.SourceOrg, b.TargetOrg} {
		var active bool
		if e := t.QueryRow(t.ctx, `SELECT is_active FROM identity.organizations WHERE id=$1 FOR SHARE`, id).Scan(&active); e != nil {
			return e
		}
		if !active {
			return ErrDenied
		}
	}
	source, _, grants, e := t.client(b.Spec.SourceClient, b.SourceOrg, b.Spec.SourceProfile == PublicDPoP)
	if e != nil {
		return e
	}
	if !slices.Contains(grants, "authorization_code") {
		return ErrDenied
	}
	actor, aud, grants, e := t.client(b.Spec.ActorClient, b.TargetOrg, false)
	if e != nil {
		return e
	}
	if !slices.Contains(grants, "urn:ietf:params:oauth:grant-type:token-exchange") {
		return ErrDenied
	}
	if b.Spec.Resource != b.Spec.ActorClient && !slices.Contains(aud, b.Spec.Resource) {
		return ErrDenied
	}
	var resourceScopes []string
	var active bool
	if e = t.QueryRow(t.ctx, `SELECT scopes,is_active FROM identity.oidc_clients WHERE client_id=$1 AND org_id=$2 FOR SHARE`, b.Spec.Resource, b.TargetOrg).Scan(&resourceScopes, &active); e != nil {
		return e
	}
	if !active {
		return ErrDenied
	}
	if _, e = Narrow(strings.Join(b.Spec.Scopes, " "), source, actor, resourceScopes); e != nil {
		return e
	}
	return nil
}
func (t *Tx) Live(b Binding) error {
	if !b.TrustActive || b.Revoked || !b.ApprovedA || !b.ApprovedB || b.Epoch != t.gate.Epoch {
		return ErrDenied
	}
	if e := b.Spec.Validate(); e != nil {
		return e
	}
	return t.Clients(b)
}
func (t *Tx) User(id, org uuid.UUID) error {
	var active bool
	e := t.QueryRow(t.ctx, `SELECT is_active FROM identity.users WHERE id=$1 AND org_id=$2 FOR SHARE`, id, org).Scan(&active)
	if e != nil {
		return e
	}
	if !active {
		return ErrDenied
	}
	return nil
}

// Context carries the bounded transaction/signing deadline into repositories.
func (t *Tx) Context() context.Context { return t.ctx }
