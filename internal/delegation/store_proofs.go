package delegation

import (
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (t *Tx) SaveProof(p Proof, raw string) error {
	data, e := json.Marshal(p)
	if e != nil {
		return e
	}
	t.effectDigest = Hash(string(data))
	_, e = t.Exec(t.ctx, `INSERT INTO identity.delegation_proofs(id,binding_id,grant_id,snapshot,assertion_hash,expires_at,epoch) VALUES($1,$2,$3,$4,$5,$6,$7)`, p.ID, p.Binding.ID, p.Grant.ID, data, Hash(raw), p.ExpiresAt, t.gate.Epoch)
	if e != nil {
		return e
	}
	return t.Event("proof.issued", p.Binding.ID, p.Binding.Spec.SourceClient, map[string]any{"proof": p.ID, "grant": p.Grant.ID, "parent_jti": p.Parent.JTI, "subject": p.Parent.Subject, "actor": p.Binding.Spec.ActorClient, "resource": p.Binding.Spec.Resource, "authority_not_after": p.AuthorityNotAfter})
}
func (t *Tx) Consume(p Proof, raw string) error {
	data, e := json.Marshal(p)
	if e != nil {
		return e
	}
	t.effectDigest = Hash(string(data))
	var exact bool
	e = t.QueryRow(t.ctx, `UPDATE identity.delegation_proofs SET consumed_at=NOW() WHERE id=$1 AND binding_id=$2 AND grant_id=$3 AND snapshot=$4::jsonb AND assertion_hash=$5 AND epoch=$6 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() RETURNING true`, p.ID, p.Binding.ID, p.Grant.ID, data, Hash(raw), t.gate.Epoch).Scan(&exact)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrDenied
	}
	return e
}
