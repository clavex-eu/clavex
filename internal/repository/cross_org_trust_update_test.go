package repository

import (
	"context"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestCrossOrgTrustConditionalUpdateAndDurableHistory(t *testing.T) {
	pool := idorPool(t)
	ctx := context.Background()
	a, b := twoOrgs(t, ctx, pool)
	t.Cleanup(func() {
		_, e := pool.Exec(ctx, `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{a, b})
		require.NoError(t, e)
	})
	clients := NewClientRepository(pool)
	cl, _, e := clients.Create(ctx, b, "a2d2i-"+uuid.NewString(), "test", []string{}, nil, []string{"client_credentials"}, nil, nil, true)
	require.NoError(t, e)
	repo := NewCrossOrgTrustRepository(pool)
	tr, e := repo.Create(ctx, a, b, []string{"read"}, []string{cl.ClientID}, nil, false, "test")
	require.NoError(t, e)
	p := UpdateCrossOrgTrustParams{AllowedClientIDs: []string{cl.ClientID}, AllowedScopes: []string{"read"}, IsActive: true}
	same, e := repo.Update(ctx, tr.ID, a, 1, p, "test-actor")
	require.NoError(t, e)
	require.EqualValues(t, 1, same.Revision)
	_, e = repo.Update(ctx, tr.ID, b, 1, p, "other-tenant")
	require.ErrorIs(t, e, pgx.ErrNoRows)
	p.RequireMFA = true
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := repo.Update(ctx, tr.ID, a, 1, p, "concurrent-actor"); errs <- e }()
	}
	wg.Wait()
	close(errs)
	success, conflict := 0, 0
	for e := range errs {
		if e == nil {
			success++
		} else {
			require.ErrorIs(t, e, ErrTrustRevision)
			conflict++
		}
	}
	require.Equal(t, 1, success)
	require.Equal(t, 1, conflict)
	var n int
	var actor string
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM identity.cross_org_trust_versions WHERE trust_id=$1`, tr.ID).Scan(&n))
	require.Equal(t, 2, n)
	require.NoError(t, pool.QueryRow(ctx, `SELECT actor FROM identity.cross_org_trust_versions WHERE trust_id=$1 AND revision=2`, tr.ID).Scan(&actor))
	require.Equal(t, "concurrent-actor", actor)
	p.AllowedClientIDs = []string{"*"}
	_, e = repo.Update(ctx, tr.ID, a, 2, p, "test")
	require.ErrorIs(t, e, ErrTrustPolicy)
}
