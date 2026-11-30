package repository

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestPublicDirectionalTrustHistory(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires isolated PostgreSQL")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(db.ConnConfig.Database, "clavex_rel03_"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(t.Context(), db)
	require.NoError(t, err)
	defer pool.Close()

	orgs := NewOrgRepository(pool)
	source, err := orgs.Create(t.Context(), "Fixture source", "source-"+uuid.NewString(), nil)
	require.NoError(t, err)
	target, err := orgs.Create(t.Context(), "Fixture target", "target-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer pool.Exec(t.Context(), "DELETE FROM identity.organizations WHERE id IN ($1,$2)", source.ID, target.ID)
	clientRepo := NewClientRepository(pool)
	client, _, err := clientRepo.Create(t.Context(), CreateClientParams{
		OrgID: target.ID, Name: "Fixture target client", TokenEndpointAuthMethod: "none",
		RedirectURIs: []string{"https://rp.example.invalid/callback"}, GrantTypes: []string{"authorization_code"},
		ResponseTypes: []string{"code"}, Scopes: []string{"openid"},
	})
	require.NoError(t, err)
	repo := NewCrossOrgTrustRepository(pool)
	out, err := repo.CreateWithStatus(t.Context(), source.ID, target.ID,
		[]string{"openid"}, []string{client.ClientID}, nil, false, "owner-fixture", false)
	require.NoError(t, err)
	require.EqualValues(t, 1, out.Revision)
	require.False(t, out.IsActive)
	updated, err := repo.Update(t.Context(), out.ID, source.ID, out.Revision,
		UpdateCrossOrgTrustParams{AllowedClientIDs: []string{client.ClientID},
			AllowedScopes: []string{"openid"}, IsActive: true}, "fixture-approver")
	require.NoError(t, err)
	require.True(t, updated.IsActive)
	require.EqualValues(t, 2, updated.Revision)
	_, err = repo.Update(t.Context(), out.ID, source.ID, out.Revision, UpdateCrossOrgTrustParams{}, "fixture-stale")
	require.ErrorIs(t, err, ErrTrustRevision)
	var actor string
	require.NoError(t, pool.QueryRow(t.Context(),
		"SELECT actor FROM identity.cross_org_trust_versions WHERE trust_id=$1 AND revision=$2",
		out.ID, updated.Revision).Scan(&actor))
	require.Equal(t, "fixture-approver", actor)
}
