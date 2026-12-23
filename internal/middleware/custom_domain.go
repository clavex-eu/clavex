package middleware

// CustomDomainResolver resolves an incoming Host header to the org_id that
// owns that custom domain. Every positive binding requires primary SQL confirmation.
//
// Cache key schema:  clavex:custom_domain:{hostname}  → org_id (UUID string)
// Positive entries are hints only: SQL revalidates ownership/active status.
// Cache TTL:         5 minutes; no cached entry authorises a revoked domain.
// Negative TTL:      30 seconds for unknown/inactive domains (avoids DB hammering)
//
// When a matching active domain is found, the context key "custom_domain_org_id"
// is set on the Echo context.  Downstream handlers can read it via
// GetCustomDomainOrgID(c).
//
// If the Host does not match any active custom domain, the middleware is a
// no-op — the request falls through to the normal :org_slug routing.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

const (
	customDomainCacheTTL    = 5 * time.Minute
	customDomainNegativeTTL = 30 * time.Second
	customDomainNotFound    = "__not_found__"
)

const customDomainOrgKey contextKey = "custom_domain_org_id"

// CustomDomainResolver looks up the Host header against active custom domains.
type CustomDomainResolver struct {
	repo    domainLookup
	rdb     redis.UniversalClient
	budgets DomainResolutionBudgets
}

// DomainResolutionBudgets are operator-selected limits, never request parameters.
// Zero values use defaults. Total includes Redis and SQL; parent deadlines win.
type DomainResolutionBudgets struct{ Total, Acquire, Query, Cache time.Duration }

func (b DomainResolutionBudgets) defaults() DomainResolutionBudgets {
	if b.Total <= 0 {
		b.Total = 500 * time.Millisecond
	}
	if b.Acquire <= 0 {
		b.Acquire = 100 * time.Millisecond
	}
	if b.Query <= 0 {
		b.Query = 350 * time.Millisecond
	}
	if b.Cache <= 0 {
		b.Cache = 25 * time.Millisecond
	}
	return b
}

type domainLookup interface {
	ResolveByDomain(context.Context, string, time.Duration, time.Duration) (*repository.CustomDomain, error)
}

// NewCustomDomainResolver creates a resolver with a separate bounded advisory
// Redis client. Close releases only that client's pool, never the shared client.
func NewCustomDomainResolver(repo *repository.CustomDomainRepository, rdb redis.UniversalClient, budgets ...DomainResolutionBudgets) *CustomDomainResolver {
	b := DomainResolutionBudgets{}.defaults()
	if len(budgets) > 0 {
		b = budgets[0].defaults()
	}
	return &CustomDomainResolver{repo: repo, rdb: boundedDomainCache(rdb, b.Cache), budgets: b}
}

func (r *CustomDomainResolver) Close() {
	if r.rdb != nil {
		_ = r.rdb.Close()
	}
}

// Clone supported configurations rather than mutate the application's Redis
// timeouts. ContextTimeoutEnabled is essential: go-redis otherwise ignores
// request deadlines for socket reads. No command retries or redirection loops.
func boundedDomainCache(client redis.UniversalClient, budget time.Duration) redis.UniversalClient {
	switch c := client.(type) {
	case *redis.Client:
		o := *c.Options()
		o.DialTimeout = budget
		o.ReadTimeout = budget
		o.WriteTimeout = budget
		o.PoolTimeout = budget
		o.ContextTimeoutEnabled = true
		o.MaxRetries = -1
		o.MinIdleConns = 0
		return redis.NewClient(&o)
	case *redis.ClusterClient:
		o := *c.Options()
		o.DialTimeout = budget
		o.ReadTimeout = budget
		o.WriteTimeout = budget
		o.PoolTimeout = budget
		o.ContextTimeoutEnabled = true
		o.MaxRetries = -1
		o.MaxRedirects = -1
		o.MinIdleConns = 0
		return redis.NewClusterClient(&o)
	case *redis.Ring:
		o := *c.Options()
		o.DialTimeout = budget
		o.ReadTimeout = budget
		o.WriteTimeout = budget
		o.PoolTimeout = budget
		o.ContextTimeoutEnabled = true
		o.MaxRetries = -1
		o.MinIdleConns = 0
		return redis.NewRing(&o)
	default:
		// Unknown cache implementations are optional; never perform unbounded I/O.
		return nil
	}
}

// Middleware returns an Echo middleware that resolves custom domains.
func (r *CustomDomainResolver) Middleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Only exact, mounted, process-level probes are tenant independent.
			if c.Request().Method == "GET" && c.Path() == c.Request().URL.Path && (c.Path() == "/healthz" || c.Path() == "/readyz") {
				return next(c)
			}
			host := normaliseHost(c.Request().Host)
			if host == "" {
				return next(c)
			}

			orgID, err := r.resolve(c.Request().Context(), host)
			if err != nil {
				return echo.NewHTTPError(http.StatusServiceUnavailable, "custom domain resolution unavailable")
			}
			if orgID == uuid.Nil {
				// Not a custom domain — pass through.
				return next(c)
			}

			c.Set(string(customDomainOrgKey), orgID)
			return next(c)
		}
	}
}

// GetCustomDomainOrgID retrieves the custom-domain org_id from the Echo context.
// Returns uuid.Nil if the request did not arrive via a custom domain.
func GetCustomDomainOrgID(c echo.Context) uuid.UUID {
	v := c.Get(string(customDomainOrgKey))
	if id, ok := v.(uuid.UUID); ok {
		return id
	}
	return uuid.Nil
}

// resolve returns the org_id for a given hostname, using Redis as a cache.
func (r *CustomDomainResolver) resolve(ctx context.Context, host string) (uuid.UUID, error) {
	ctx, cancel := context.WithTimeout(ctx, r.budgets.Total)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return uuid.Nil, err
	}
	cacheKey := "clavex:custom_domain:" + host

	// Check Redis cache first.
	cached, err := r.cacheGet(ctx, cacheKey)
	if ctx.Err() != nil {
		return uuid.Nil, ctx.Err()
	}
	if err == nil {
		if cached == customDomainNotFound {
			return uuid.Nil, nil
		}
		// A cached positive is only a hint: SQL must still confirm current
		// ownership/active state. Otherwise a stale fill can outlive revocation
		// or deletion even after DEL. No licence query occurs here.
	}

	// A positive cache hint or miss both require authoritative domain validation.
	domain, dbErr := r.repo.ResolveByDomain(ctx, host, r.budgets.Acquire, r.budgets.Query)
	if ctx.Err() != nil {
		return uuid.Nil, ctx.Err()
	}
	if errors.Is(dbErr, pgx.ErrNoRows) {
		// Cache the negative result.
		r.cacheSet(ctx, cacheKey, customDomainNotFound, customDomainNegativeTTL)
		return uuid.Nil, nil
	}
	if dbErr != nil {

		return uuid.Nil, dbErr
	}

	if domain.Status != "active" {
		r.cacheSet(ctx, cacheKey, customDomainNotFound, customDomainNegativeTTL)
		return uuid.Nil, nil
	}

	// Cache the positive result.
	r.cacheSet(ctx, cacheKey, domain.OrgID.String(), customDomainCacheTTL)
	return domain.OrgID, nil
}

func (r *CustomDomainResolver) cacheGet(ctx context.Context, key string) (string, error) {
	if r.rdb == nil {
		return "", redis.Nil
	}
	c, cancel := context.WithTimeout(ctx, r.budgets.Cache)
	defer cancel()
	return r.rdb.Get(c, key).Result()
}
func (r *CustomDomainResolver) cacheSet(ctx context.Context, key, value string, ttl time.Duration) {
	if r.rdb == nil || ctx.Err() != nil {
		return
	}
	c, cancel := context.WithTimeout(ctx, r.budgets.Cache)
	defer cancel()
	_ = r.rdb.Set(c, key, value, ttl).Err()
}

// normaliseHost strips the port from a Host header value and lower-cases it.
func normaliseHost(host string) string {
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		// No port — use as-is.
		h = host
	}
	return strings.ToLower(strings.TrimSpace(h))
}
