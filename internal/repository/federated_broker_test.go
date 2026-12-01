package repository

import (
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestNationalBrokerSharedAuthority(t *testing.T) {
	if os.Getenv("CLAVEX_FID05_BROKER_OWNED_DB") != "1" {
		t.Skip("isolated schema 208 federation fixture required")
	}
	first, second := idorPool(t), idorPool(t)
	require.Equal(t, "clavex_fid05_owned", first.Config().ConnConfig.Database)
	ctx := t.Context()
	a, b := NewFederatedIdentityRepository(first), NewFederatedIdentityRepository(second)
	org, other := twoOrgs(t, ctx, first)
	for _, scheme := range []string{"cie", "bundid", "oidc", "github"} {
		t.Run(scheme, func(t *testing.T) {
			user, err := NewUserRepository(first).Create(ctx, org, "broker-fixture-"+scheme+"@example.test", nil, nil)
			require.NoError(t, err)
			const issuer = "https://oidc.example.test/issuer"
			reg, err := NewIDPRepository(first).Create(ctx, &models.IdentityProvider{OrgID: org, Name: scheme,
				ProviderType: scheme, ClientID: "upstream-rp", IsActive: true}, "fixture")
			require.NoError(t, err)
			p, initial, err := a.BrokerProvider(ctx, org, reg.ID, scheme)
			require.NoError(t, err)
			require.Nil(t, p)
			require.Equal(t, FederationCompatibility, initial.Policy)

			var outstandingLegacyCode *AuthCode
			if scheme == "oidc" {
				redirect := "https://legacy-rp.example.test/callback"
				client, _, err := NewClientRepository(first).Create(ctx, org, "", "legacy RP", []string{redirect}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
				require.NoError(t, err)
				legacy := FederatedCodeProvenance{Broker: &models.BrokerCodeAuthority{Legacy: true, RegistrationID: reg.ID,
					Scheme: scheme, SettingsAt: reg.UpdatedAt, Audience: reg.ClientID}}
				codes := NewAuthCodeRepository(first)
				code := CreateAuthCodeParams{OrgID: org, ClientID: client.ClientID, UserID: user.ID, CodeHash: uuid.NewString(),
					RedirectURI: redirect, Scope: "openid", ExpiresAt: time.Now().Add(time.Minute)}
				require.NoError(t, codes.Create(WithFederatedCode(ctx, legacy), code))
				outstandingLegacyCode, err = codes.Consume(ctx, code.CodeHash)
				require.NoError(t, err)
			}
			key := sha256.Sum256([]byte("owned subject fixture"))
			policy := NationalBrokerPolicy{Policy: FederationBindingOnly, SelfService: true, Issuer: issuer, VerifiedAttributeMatching: scheme == "cie", MapRoles: scheme == "oidc"}
			require.ErrorIs(t, a.ConfigureBrokerProvider(ctx, other, reg.ID, user.ID, scheme, 0, policy, key[:]), pgx.ErrNoRows)
			require.NoError(t, a.ConfigureBrokerProvider(ctx, org, reg.ID, user.ID, scheme, 0, policy, key[:]))
			if outstandingLegacyCode != nil {
				require.ErrorIs(t, NewAuthCodeRepository(second).FinalizeFederatedCode(ctx, outstandingLegacyCode, "legacy-denied", uuid.New(),
					func(context.Context) error { t.Error("legacy code redeemed after managed activation"); return nil }), ErrFederationAuthority)
			}
			p, current, err := b.BrokerProvider(ctx, org, reg.ID, scheme)
			require.NoError(t, err)
			require.Equal(t, policy, current)
			require.NotNil(t, p)
			links, err := a.SelfServiceSchemes(ctx, org)
			require.NoError(t, err)
			require.Contains(t, links, FederationLinkOption{Scheme: scheme + ":" + reg.ID.String(), Label: scheme})
			var wg sync.WaitGroup
			start := make(chan struct{})
			results := make(chan error, 2)
			for _, repo := range []*FederatedIdentityRepository{a, b} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					results <- repo.ConfigureBrokerProvider(ctx, org, reg.ID, user.ID, scheme, p.Revision, policy, key[:])
				}()
			}
			close(start)
			wg.Wait()
			close(results)
			var success int
			for err := range results {
				if err == nil {
					success++
					continue
				}
				require.ErrorIs(t, err, pgx.ErrNoRows)
			}
			require.Equal(t, 1, success)
			proof := &models.BrokerCodeAuthority{Scheme: scheme, RegistrationID: reg.ID, SettingsAt: reg.UpdatedAt, Issuer: issuer, Audience: reg.ClientID}
			format := "sub"
			if scheme == "github" {
				proof.Protocol = "oauth2"
				format = "account_id"
			}
			id := VerifiedFederatedIdentity{Issuer: issuer, Protocol: proof.IdentityProtocol(), Format: format, Scope: reg.ClientID, BrokerTrust: proof}
			require.NoError(t, id.DigestSubject(key[:], org, p.ID, "fixture-subject"))
			if scheme == "cie" {
				digest := sha256.Sum256([]byte("synthetic signed fiscal claim"))
				id.VerifiedAttributeDigest = digest[:]
			}
			_, err = b.ResolveBinding(ctx, p, id)
			require.ErrorIs(t, err, pgx.ErrNoRows)
			marker := sha256.Sum256([]byte("independent proof of local account control"))
			enroll, err := a.NewEnrollment(ctx, p, user.ID, user.ID, marker[:])
			require.NoError(t, err)
			_, err = b.StartEnrollment(ctx, p, "request", enroll.Challenge, nil)
			require.ErrorIs(t, err, pgx.ErrNoRows)
			_, err = b.StartEnrollment(ctx, p, "request", enroll.Challenge, marker[:])
			require.NoError(t, err)
			self, err := b.CompleteEnrollment(ctx, p, enroll.ID, "request", id)
			require.NoError(t, err)
			require.True(t, self)
			require.NoError(t, a.DecideEnrollment(ctx, p, enroll.ID, user.ID, marker[:], true, false))
			binding, err := b.ResolveBinding(ctx, p, id)
			require.NoError(t, err)
			require.Equal(t, user.ID, binding.UserID)
			if scheme == "cie" {
				enrolledAttribute := id
				require.NoError(t, enrolledAttribute.DigestSubject(key[:], org, p.ID, "admin-enrolled-subject"))
				adminEnrollment, err := a.NewEnrollment(ctx, p, user.ID, user.ID, nil)
				require.NoError(t, err)
				_, err = b.StartEnrollment(ctx, p, "admin-request", adminEnrollment.Challenge, nil)
				require.NoError(t, err)
				self, err := b.CompleteEnrollment(ctx, p, adminEnrollment.ID, "admin-request", enrolledAttribute)
				require.NoError(t, err)
				require.False(t, self)
				require.NoError(t, a.DecideEnrollment(ctx, p, adminEnrollment.ID, user.ID, nil, true, true))

				differentSubject := enrolledAttribute
				require.NoError(t, differentSubject.DigestSubject(key[:], org, p.ID, "new-signed-subject"))
				matched, err := b.ResolveVerifiedAttribute(ctx, p, differentSubject)
				require.NoError(t, err)
				require.Equal(t, binding.UserID, matched.UserID)
				differentSubject.Scope = "wrong-upstream-audience"
				_, err = b.ResolveVerifiedAttribute(ctx, p, differentSubject)
				require.ErrorIs(t, err, pgx.ErrNoRows)
			}
			callback := "https://rp.example.test/callback"
			client, _, err := NewClientRepository(first).Create(ctx, org, "", "RP", []string{callback}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
			require.NoError(t, err)
			code := CreateAuthCodeParams{OrgID: org, ClientID: client.ClientID, UserID: user.ID, CodeHash: uuid.NewString(),
				RedirectURI: callback, Scope: "openid", ExpiresAt: time.Now().Add(time.Minute)}
			provenance := FederatedCodeProvenance{ProviderID: p.ID, BindingID: binding.ID, ClientCreatedAt: client.CreatedAt, SecurityEpoch: p.SecurityEpoch, Broker: proof}
			codes := NewAuthCodeRepository(first)
			if scheme == "oidc" {
				appRole, err := NewUserRepository(first).CreateRole(ctx, org, "managed-application-role", nil)
				require.NoError(t, err)
				var builtIn uuid.UUID
				require.NoError(t, first.QueryRow(ctx, `INSERT INTO roles(org_id,name,is_system) VALUES($1,'reserved-fixture',true) RETURNING id`, org).Scan(&builtIn))
				proof.RoleNames = []string{appRole.Name, "reserved-fixture"}
				require.NoError(t, codes.Create(WithFederatedCode(ctx, provenance), code))
				var appAssigned, systemAssigned bool
				require.NoError(t, first.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_id=$1 AND role_id=$2),
					EXISTS(SELECT 1 FROM user_roles WHERE user_id=$1 AND role_id=$3)`, user.ID, appRole.ID, builtIn).Scan(&appAssigned, &systemAssigned))
				require.True(t, appAssigned)
				require.False(t, systemAssigned)
				code.CodeHash = uuid.NewString()
			}

			require.NoError(t, codes.Create(WithFederatedCode(ctx, provenance), code))
			redeemer := NewAuthCodeRepository(second)
			consumed, err := redeemer.Consume(ctx, code.CodeHash)
			require.NoError(t, err)
			require.NoError(t, a.RevokeBinding(ctx, p, binding.ID, user.ID))
			require.ErrorIs(t, redeemer.FinalizeFederatedCode(ctx, consumed, "forbidden", uuid.New(), func(context.Context) error {
				t.Error("revoked binding reached issuance")
				return nil
			}), ErrFederationAuthority)
			require.ErrorIs(t, codes.Create(WithFederatedCode(ctx, provenance), code), ErrFederationAuthority)

			p, _, err = b.BrokerProvider(ctx, org, reg.ID, scheme)
			require.NoError(t, err)
			policy.Policy = FederationJIT
			require.NoError(t, a.ConfigureBrokerProvider(ctx, org, reg.ID, user.ID, scheme, p.Revision, policy, key[:]))
			p, _, err = b.BrokerProvider(ctx, org, reg.ID, scheme)
			require.NoError(t, err)
			id.VerifiedAttributeDigest = nil
			require.NoError(t, id.DigestSubject(key[:], org, p.ID, "first-seen-jit"))
			_, err = a.ProvisionBrokerBinding(ctx, p, id, strings.ToUpper(user.Email))
			require.ErrorIs(t, err, ErrFederationAuthority)
			type result struct {
				binding FederatedBinding
				err     error
			}
			jit := make(chan result, 2)
			for _, repo := range []*FederatedIdentityRepository{a, b} {
				go func() {
					binding, err := repo.ProvisionBrokerBinding(ctx, p, id, "new-broker@example.test")
					jit <- result{binding, err}
				}()
			}
			firstLogin, secondLogin := <-jit, <-jit
			require.NoError(t, firstLogin.err)
			require.NoError(t, secondLogin.err)
			require.Equal(t, firstLogin.binding, secondLogin.binding)
			require.NotEqual(t, user.ID, firstLogin.binding.UserID)

			_, err = first.Exec(ctx, `UPDATE identity_providers SET provider_type='custom' WHERE id=$1`, reg.ID)
			require.Error(t, err, "a managed registration cannot be reassigned to a different protocol handler")
			_, err = first.Exec(ctx, `UPDATE identity_providers SET is_active=false,updated_at=clock_timestamp() WHERE id=$1`, reg.ID)
			require.NoError(t, err)
			disabled, _, err := b.BrokerProvider(ctx, org, reg.ID, scheme)
			require.NoError(t, err)
			require.False(t, disabled.Enabled)

		})
	}
}
