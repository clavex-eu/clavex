package handler

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/webhook"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestIssuerRetirement(t *testing.T) {
	f := vciFixture(t)
	ctx := t.Context()
	org := f.org.ID
	u, err := repository.NewUserRepository(f.pool).Create(ctx, org, "held@example.test", nil, nil)
	require.NoError(t, err)
	reserve := func(jti string) error {
		tx, e := f.pool.Begin(ctx)
		require.NoError(t, e)
		defer tx.Rollback(ctx)
		_, e = repository.NewOID4WRepository(tx).ReserveCodeResponse(ctx, org, u.ID, f.cfg.ID, time.Now().Add(time.Hour), jti, append(make([]byte, 31), jti[0]), append(make([]byte, 31), jti[0]), 1)
		if e != nil {
			return e
		}
		return tx.Commit(ctx)
	}
	require.NoError(t, reserve("a"))
	require.ErrorIs(t, reserve("b"), pgx.ErrNoRows)
	user := NewUserHandler(f.pool, nil, webhook.New(repository.NewWebhookRepository(f.pool), nil))
	tenant := NewOrgHandler(f.pool)
	remove := func(subject bool) int {
		e := echo.New()
		rec := httptest.NewRecorder()
		c := e.NewContext(httptest.NewRequest("DELETE", "/", nil), rec)
		var err error
		if subject {
			c.SetParamNames("org_id", "id")
			c.SetParamValues(org.String(), u.ID.String())
			err = user.Delete(c)
		} else {
			c.SetParamNames("id")
			c.SetParamValues(org.String())
			err = tenant.Delete(c)
		}
		if err != nil {
			e.HTTPErrorHandler(err, c)
		}
		return rec.Code
	}
	require.Equal(t, 409, remove(true))
	require.Equal(t, 409, remove(false))
	_, err = f.pool.Exec(ctx, `INSERT INTO identity.issuance_authorities(org_id,id,user_id,code_id,policy_revision,issued_at,expires_at,exhausted_at)
 VALUES($1,$2,$3,gen_random_uuid(),'code-response-v1',now()-interval '181 days',now()-interval '180 days',now()-interval '180 days')`, org, uuid.New(), u.ID)
	require.NoError(t, err)
	worker := audit.NewRetentionWorker(repository.NewAuditRepository(f.pool), time.Hour)
	worker.Start(ctx)
	worker.Stop()
	var n, held int
	require.NoError(t, f.pool.QueryRow(ctx, `select count(*),coalesce(sum(reserved),0) from identity.issuance_authorities a left join identity.issuance_terms t on t.authority_id=a.id where a.org_id=$1`, org).Scan(&n, &held))
	require.Equal(t, 1, n)
	require.Equal(t, 1, held)
	t.Log("Retained reserved request, rejected replacement and both erasures, purged expired authority")
	g := vciFixture(t)
	org = g.org.ID
	u, err = repository.NewUserRepository(f.pool).Create(ctx, org, "retired@example.test", nil, nil)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `INSERT INTO identity.issuance_authorities(org_id,id,user_id,code_id,policy_revision,expires_at,exhausted_at)
 VALUES($1,$2,$3,gen_random_uuid(),'code-response-v1',now()+interval '1 hour',now())`, org, uuid.New(), u.ID)
	require.NoError(t, err)
	require.Equal(t, 204, remove(true))
	require.NoError(t, f.pool.QueryRow(ctx, `select count(*) from identity.issuance_authorities where org_id=$1 and user_id is null`, org).Scan(&n))
	require.Equal(t, 1, n)
	require.Equal(t, 409, remove(false))
	org = vciFixture(t).org.ID
	require.Equal(t, 204, remove(false))
}
