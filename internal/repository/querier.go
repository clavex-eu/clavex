package repository

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Querier lets issuance repositories share the same transaction. It does not
// enable RLS or change tenant policy by itself.
type Querier interface {
	Begin(context.Context) (pgx.Tx, error)
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// A query binding is server-created, scoped to the owning pool and request.
// It lets existing tenant/client/key lookups participate in an issuance
// transaction instead of acquiring another pool connection. Other repositories
// or other pools retain their own failure and isolation behaviour.
type queryTransactionKey struct{}
type queryTransaction struct {
	pool *pgxpool.Pool
	tx   pgx.Tx
}

func WithQueryTransaction(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, queryTransactionKey{}, queryTransaction{pool: pool, tx: tx})
}
func queryForContext(ctx context.Context, pool *pgxpool.Pool) Querier {
	if scoped, ok := ctx.Value(queryTransactionKey{}).(queryTransaction); ok && scoped.pool == pool && scoped.tx != nil {
		return scoped.tx
	}
	return pool
}
