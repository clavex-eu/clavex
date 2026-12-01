package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestSharedFederatedSPIDLifecycle(t *testing.T) {
	if os.Getenv("CLAVEX_FID04_OWNED_DB") != "1" {
		t.Skip("isolated schema 205 fixture database required")
	}
	pool, other := idorPool(t), idorPool(t)
	require.Equal(t, "clavex_fid04_owned", pool.Config().ConnConfig.Database)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r, replica := NewFederatedIdentityRepository(pool), NewFederatedIdentityRepository(other)
	org, cross := twoOrgs(t, ctx, pool)
	owner, err := NewUserRepository(pool).Create(ctx, org, "local-owner@example.test", nil, nil)
	require.NoError(t, err)
	admin, err := NewUserRepository(pool).Create(ctx, org, "local-admin@example.test", nil, nil)
	require.NoError(t, err)
	otherUser, err := NewUserRepository(pool).Create(ctx, cross, "outside@example.test", nil, nil)
	require.NoError(t, err)
	_, err = NewSPIDRepository(pool).UpsertSPIDConfig(ctx, &models.SPIDConfig{OrgID: org, AuthnLevel: 2, AttributeSet: []string{"spidCode", "fiscalNumber"}, IsActive: true})
	require.NoError(t, err)
	legacy, policy, err := r.SPIDProvider(ctx, org)
	require.NoError(t, err)
	require.Nil(t, legacy)
	require.Equal(t, FederationCompatibility, policy)

	settings := FederationResolutionSettings{IdentityPolicy: FederationCompatibility, SelfService: true, VerifiedAttributeMatching: true}
	key := sha256.Sum256([]byte("isolated federation test key"))
	require.NoError(t, r.ConfigureSPIDProvider(ctx, org, admin.ID, 0, settings, key[:]))
	p, _, err := replica.SPIDProvider(ctx, org)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.ErrorIs(t, r.ConfigureSPIDProvider(ctx, org, admin.ID, 0, settings, key[:]), pgx.ErrNoRows)
	require.ErrorIs(t, r.ConfigureSPIDProvider(ctx, cross, admin.ID, 0, settings, key[:]), pgx.ErrNoRows)
	_, err = r.NewEnrollment(ctx, p, otherUser.ID, admin.ID, nil)
	require.ErrorIs(t, err, ErrFederationAuthority)
	exact, err := replica.ResolveBinding(ctx, p, VerifiedFederatedIdentity{})
	require.ErrorIs(t, err, ErrFederationAuthority)
	require.Equal(t, uuid.Nil, exact.ID)

	issuer := "https://" + uuid.NewString() + ".example.test/idp"
	const sp = "https://fid04-test-sp.example.test"
	const metadata = "synthetic registry record"
	var trust models.SPIDCodeAuthority
	trust.Issuer, trust.EntityID = issuer, sp
	sum := sha256.Sum256([]byte(metadata))
	trust.MetadataSHA256 = hex.EncodeToString(sum[:])
	require.NoError(t, pool.QueryRow(ctx, `INSERT INTO spid_instance_config(entity_id) VALUES($1) ON CONFLICT ((true)) DO UPDATE SET entity_id=EXCLUDED.entity_id, updated_at=clock_timestamp() RETURNING updated_at`, sp).Scan(&trust.RegistrationAt))
	_, err = pool.Exec(ctx, `INSERT INTO spid_idp_registry(entity_id,display_name,metadata_url,metadata_xml) VALUES($1,'Owned fixture',$1,$2)`, issuer, metadata)
	require.NoError(t, err)
	require.NoError(t, pool.QueryRow(ctx, `SELECT updated_at FROM spid_configs WHERE org_id=$1`, org).Scan(&trust.SettingsAt))
	mkIdentity := func(subject, ns string) VerifiedFederatedIdentity {
		fp := VerifiedFederatedIdentity{Issuer: ns, Protocol: "spid-saml2", Format: "spid:spidCode", Scope: sp, SPIDTrust: &trust}
		require.NoError(t, fp.DigestSubject(key[:], org, p.ID, subject))
		attribute := fp
		attribute.Format = "spid:fiscalNumber"
		require.NoError(t, attribute.DigestSubject(key[:], org, p.ID, "synthetic attribute"))
		fp.VerifiedAttributeDigest = attribute.Digest
		return fp
	}
	identity := mkIdentity("enrolled-spid-code", issuer)
	selfProof := sha256.Sum256([]byte("local verified session"))
	wrongProof := sha256.Sum256([]byte("wrong local session"))
	link, err := r.NewEnrollment(ctx, p, owner.ID, owner.ID, selfProof[:])
	require.NoError(t, err)
	_, err = replica.StartEnrollment(ctx, p, "req-local-link", link.Challenge, wrongProof[:])
	require.ErrorIs(t, err, pgx.ErrNoRows)
	linkID, err := replica.StartEnrollment(ctx, p, "req-local-link", link.Challenge, selfProof[:])
	require.NoError(t, err)
	require.Equal(t, link.ID, linkID)
	_, err = r.StartEnrollment(ctx, p, "req-replayed", link.Challenge, selfProof[:])
	require.ErrorIs(t, err, pgx.ErrNoRows)
	_, err = replica.CompleteEnrollment(ctx, p, linkID, "req-wrong", identity)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	self, err := replica.CompleteEnrollment(ctx, p, linkID, "req-local-link", identity)
	require.NoError(t, err)
	require.True(t, self)
	require.ErrorIs(t, r.DecideEnrollment(ctx, p, linkID, admin.ID, nil, true, false), pgx.ErrNoRows)
	require.ErrorIs(t, r.DecideEnrollment(ctx, p, linkID, admin.ID, selfProof[:], true, false), pgx.ErrNoRows)
	require.ErrorIs(t, r.DecideEnrollment(ctx, p, linkID, owner.ID, wrongProof[:], true, false), pgx.ErrNoRows)
	require.NoError(t, r.CheckLinkProof(ctx, p, owner.ID, selfProof[:], linkID))
	require.NoError(t, r.DecideEnrollment(ctx, p, linkID, owner.ID, selfProof[:], true, false))
	require.ErrorIs(t, r.DecideEnrollment(ctx, p, linkID, owner.ID, selfProof[:], true, false), pgx.ErrNoRows)
	binding, err := replica.ResolveBinding(ctx, p, identity)
	require.NoError(t, err)
	require.Equal(t, owner.ID, binding.UserID)
	_, err = replica.ResolveVerifiedAttribute(ctx, p, identity)
	require.ErrorIs(t, err, pgx.ErrNoRows, "self-service cannot authorize an attribute matching policy")

	enroll := func(subject string, user uuid.UUID) uuid.UUID {
		challenge, err := r.NewEnrollment(ctx, p, user, admin.ID, nil)
		require.NoError(t, err)
		id, err := replica.StartEnrollment(ctx, p, "req-"+subject, challenge.Challenge, nil)
		require.NoError(t, err)
		self, err := replica.CompleteEnrollment(ctx, p, id, "req-"+subject, mkIdentity(subject, issuer))
		require.NoError(t, err)
		require.False(t, self)
		return id
	}
	authoritative := enroll("approved-subject", owner.ID)
	require.NoError(t, r.DecideEnrollment(ctx, p, authoritative, admin.ID, nil, true, true))
	secondary := mkIdentity("new-subject-same-verified-attribute", issuer)
	_, err = replica.ResolveBinding(ctx, p, secondary)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	matched, err := replica.ResolveVerifiedAttribute(ctx, p, secondary)
	require.NoError(t, err)
	require.Equal(t, owner.ID, matched.UserID)
	_, err = replica.ResolveVerifiedAttribute(ctx, p, mkIdentity("new-subject-same-verified-attribute", "https://another-idp.example.test"))
	require.ErrorIs(t, err, pgx.ErrNoRows)
	collision := enroll("conflicting-subject", admin.ID)
	require.Error(t, r.DecideEnrollment(ctx, p, collision, admin.ID, nil, true, true))
	var state string
	require.NoError(t, pool.QueryRow(ctx, `SELECT state FROM federated_identity_enrollments WHERE id=$1`, collision).Scan(&state))
	require.Equal(t, "verified", state, "conflicting attribute approval must roll back")
	var auditCount int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE org_id=$1 AND resource_id=$2 AND action='federation.enrollment.approved'`, org, collision.String()).Scan(&auditCount))
	require.Zero(t, auditCount)

	const callback = "https://local-rp.example.test/callback"
	client, _, err := NewClientRepository(pool).Create(ctx, org, "", "Owned fixture", []string{callback}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	// Round-trip the same provenance used by the SPID callback and reuse path.
	code := CreateAuthCodeParams{OrgID: org, ClientID: client.ClientID, UserID: owner.ID, CodeHash: uuid.NewString(), RedirectURI: callback, Scope: "openid", ExpiresAt: time.Now().Add(time.Minute)}
	proof := FederatedCodeProvenance{ProviderID: p.ID, BindingID: matched.ID, SecurityEpoch: p.SecurityEpoch, ClientCreatedAt: client.CreatedAt, SPID: &trust}
	codes := NewAuthCodeRepository(pool)
	require.NoError(t, codes.Create(WithFederatedCode(ctx, proof), code))
	consumed, err := NewAuthCodeRepository(other).Consume(ctx, code.CodeHash)
	require.NoError(t, err)
	require.Equal(t, matched.ID, consumed.Federation.BindingID)
	revocation, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer revocation.Rollback(context.Background())
	require.NoError(t, lockSPIDProvider(ctx, revocation, org, p.ID, p.SecurityEpoch))
	result := make(chan error, 1)
	go func() {
		result <- NewAuthCodeRepository(other).FinalizeFederatedCode(ctx, consumed, "must-not-issue", uuid.New(), func(context.Context) error {
			t.Error("revoked credential was issued")
			return nil
		})
	}()
	select {
	case err := <-result:
		t.Fatalf("redemption did not wait for authoritative revocation: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_, err = revocation.Exec(ctx, `UPDATE federated_identity_bindings SET revoked_at=clock_timestamp(),revoked_by=$2 WHERE id=$1`, matched.ID, admin.ID)
	require.NoError(t, err)
	require.NoError(t, revocation.Commit(ctx))
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrFederationAuthority)
	case <-time.After(5 * time.Second):
		t.Fatal("redemption did not finish after revocation")
	}

	_, err = replica.ResolveVerifiedAttribute(ctx, p, secondary)
	require.ErrorIs(t, err, ErrFederationAuthority)
	code.CodeHash = uuid.NewString()
	require.ErrorIs(t, codes.Create(WithFederatedCode(ctx, proof), code), ErrFederationAuthority)
}
