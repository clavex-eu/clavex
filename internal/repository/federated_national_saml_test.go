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

func TestBundIDSAMLSharedAuthority(t *testing.T) {
	if os.Getenv("CLAVEX_FID05_OWNED_DB") != "1" {
		t.Skip("isolated schema 207 SQL fixture required")
	}
	first, second := idorPool(t), idorPool(t)
	require.Equal(t, "clavex_fid05_owned", first.Config().ConnConfig.Database)
	ctx := t.Context()
	a, b := NewFederatedIdentityRepository(first), NewFederatedIdentityRepository(second)
	org, other := twoOrgs(t, ctx, first)
	const issuer = "https://bundid.example.test/issuer"
	const entity = "https://local-sp.example.test/metadata"
	settings, err := NewBundIDSAMLRepository(first).UpsertConfig(ctx, &models.BundIDSAMLConfig{OrgID: org, EntityID: entity,
		OrgName: "Fixture", OrgDisplayName: "Fixture", OrgURL: "https://example.test", ContactEmail: "fixture@example.test",
		Environment: "integration", MinLoA: "substantial", AttributeSet: []string{"PersonIdentifier"}, IsActive: true})
	require.NoError(t, err)
	p, policy, err := a.NationalSAMLProvider(ctx, org, "bundid-saml")
	require.NoError(t, err)
	require.Nil(t, p)
	require.Equal(t, FederationCompatibility, policy.Policy)
	user, err := NewUserRepository(first).Create(ctx, org, "existing-fixture@example.test", nil, nil)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("synthetic pinned certificate"))
	pin := hex.EncodeToString(sum[:])
	key := sha256.Sum256([]byte("synthetic subject key"))
	policy = NationalSAMLPolicy{Policy: FederationBindingOnly, SelfService: true, Issuer: issuer, IdpSigningFingerprint: pin}
	require.NoError(t, a.ConfigureNationalSAMLProvider(ctx, org, user.ID, "bundid-saml", 0, policy, key[:]))
	p, _, err = b.NationalSAMLProvider(ctx, org, "bundid-saml")
	require.NoError(t, err)
	require.NotNil(t, p)
	cross, _, err := b.NationalSAMLProvider(ctx, other, "bundid-saml")
	require.NoError(t, err)
	require.Nil(t, cross)
	proof := &models.NationalSAMLCodeAuthority{Scheme: "bundid-saml", RegistrationID: org, SettingsAt: settings.UpdatedAt,
		Issuer: issuer, EntityID: entity, IdpSigningFingerprint: pin}
	id := VerifiedFederatedIdentity{Issuer: issuer, Protocol: "bundid-saml2", Format: "persistent-fixture", Scope: entity, NationalSAMLTrust: proof}
	require.NoError(t, id.DigestSubject(key[:], org, p.ID, "synthetic-pseudonym"))
	marker := sha256.Sum256([]byte("synthetic local-account proof"))
	row, err := a.NewEnrollment(ctx, p, user.ID, user.ID, marker[:])
	require.NoError(t, err)
	_, err = b.StartEnrollment(ctx, p, "owned-request", row.Challenge, nil)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	_, err = b.StartEnrollment(ctx, p, "owned-request", row.Challenge, marker[:])
	require.NoError(t, err)
	self, err := b.CompleteEnrollment(ctx, p, row.ID, "owned-request", id)
	require.NoError(t, err)
	require.True(t, self)
	require.NoError(t, a.DecideEnrollment(ctx, p, row.ID, user.ID, marker[:], true, false))
	binding, err := b.ResolveBinding(ctx, p, id)
	require.NoError(t, err)
	require.Equal(t, user.ID, binding.UserID)
	callback := "https://rp.example.test/callback"
	client, _, err := NewClientRepository(first).Create(ctx, org, "", "RP", []string{callback}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	code := CreateAuthCodeParams{OrgID: org, ClientID: client.ClientID, UserID: user.ID, CodeHash: uuid.NewString(), RedirectURI: callback, Scope: "openid", ExpiresAt: time.Now().Add(time.Minute)}
	provenance := FederatedCodeProvenance{ProviderID: p.ID, BindingID: binding.ID, ClientCreatedAt: client.CreatedAt, SecurityEpoch: p.SecurityEpoch, NationalSAML: proof}
	codes := NewAuthCodeRepository(first)
	require.NoError(t, codes.Create(WithFederatedCode(ctx, provenance), code))
	consumed, err := NewAuthCodeRepository(second).Consume(ctx, code.CodeHash)
	require.NoError(t, err)
	require.NoError(t, a.RevokeBinding(ctx, p, binding.ID, user.ID))
	err = NewAuthCodeRepository(second).FinalizeFederatedCode(ctx, consumed, "must-not-issue", uuid.New(), func(context.Context) error {
		t.Error("revoked identity reached issuance")
		return nil
	})
	require.ErrorIs(t, err, ErrFederationAuthority)
}
