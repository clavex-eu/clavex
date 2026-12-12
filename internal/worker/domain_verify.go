package worker

import (
	"context"
	"errors"
	"github.com/clavex-eu/clavex/internal/workerlock"
	"os"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/customdomain"
	"github.com/clavex-eu/clavex/internal/domainverify"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

// Options are configured by the server, never supplied in a customer request.
type DomainVerifyOptions struct {
	Policy     capability.Policy
	Invalidate func(context.Context, string)
}

const domainVerifyInterval = 3 * time.Minute

const lockDomainVerify int64 = 0x636c_7876_7269_6600 // "clxvrif"

// RunDomainVerifyWorker re-checks pending custom domains as their CNAME
// propagates and activates the ones that now point at the Clavex target. It runs
// only when a CNAME target is configured. Under multiple replicas an advisory
// lock ensures a single reconciler per tick.
func RunDomainVerifyWorker(ctx context.Context, pool *pgxpool.Pool, resolver domainverify.Resolver, options ...DomainVerifyOptions) {
	target := strings.TrimSuffix(os.Getenv("CLAVEX_CLOUD_CNAME_TARGET"), ".")
	if target == "" {
		return // verification not configured — nothing to poll
	}
	log.Info().Msg("domain-verify-worker: started (interval=3m)")

	var option DomainVerifyOptions
	if len(options) > 0 {
		option = options[0]
	}
	tick := func() {
		workerlock.WithLeaderLock(ctx, pool, lockDomainVerify, func() { verifyPendingDomains(ctx, pool, resolver, target, option.Policy, option.Invalidate) })
	}

	tick()
	ticker := time.NewTicker(domainVerifyInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("domain-verify-worker: stopping")
			return
		case <-ticker.C:
			tick()
		}
	}
}

// One production worker pass; tests invoke this rather than waiting three minutes.
func verifyPendingDomains(ctx context.Context, pool *pgxpool.Pool, resolver domainverify.Resolver, target string, policy capability.Policy, invalidate func(context.Context, string)) {
	repo := repository.NewCustomDomainRepository(pool)
	service := customdomain.New(repo, policy, resolver, target, invalidate)
	pending, err := repo.ListPending(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("domain-verify-worker: list pending failed")
		return
	}
	for _, d := range pending {
		if _, err := service.VerifyPending(ctx, d.OrgID, d.ID); err != nil {
			if !errors.Is(err, customdomain.ErrBusinessRequired) && !errors.Is(err, customdomain.ErrOwnership) {
				log.Warn().Err(err).Msg("domain-verify-worker: admitted transition failed")
			}
			continue
		}
	}
}
