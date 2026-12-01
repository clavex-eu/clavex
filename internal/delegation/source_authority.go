package delegation

// ParentAuthority is evaluated under the shared source-authority lock already
// held by Transaction. An absence here is safe only because revocation takes
// the incompatible lock on the pre-existing singleton, through COMMIT.
func (t *Tx) ParentAuthority(p Parent) error {
	var revoked bool
	if err := t.QueryRow(t.ctx, `SELECT identity.delegation_parent_revoked($1)`, p.JTI).Scan(&revoked); err != nil {
		return err
	}
	if revoked {
		return ErrDenied
	}
	return nil
}
