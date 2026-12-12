package server

import (
	"context"
	"net"
	"time"

	"github.com/clavex-eu/clavex/internal/alerting"
	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/crypto"
	gdprpkg "github.com/clavex-eu/clavex/internal/gdpr"
	"github.com/clavex-eu/clavex/internal/ingressreconcile"
	"github.com/clavex-eu/clavex/internal/merkle"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/scimpush"
	"github.com/clavex-eu/clavex/internal/shield"
	"github.com/clavex-eu/clavex/internal/webhook"
	"github.com/clavex-eu/clavex/internal/worker"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"
)

// workerRuntime owns the in-process server background jobs. The composition
// root supplies existing authority operations and starts the protocol listeners.
type workerRuntime struct {
	lifecycle        *worker.Lifecycle
	pool             *pgxpool.Pool
	enc              *crypto.Encryptor
	projection       worker.EntityProjectionWork
	auditDispatcher  *audit.Dispatcher
	auditRetention   *audit.RetentionWorker
	gdprRetention    *gdprpkg.RetentionWorker
	scim             *scimpush.Pusher
	webhook          *webhook.Dispatcher
	webhookRepo      *repository.WebhookRepository
	pamNotifier      *alerting.PAMNotifier
	auditSealer      *merkle.Sealer
	feed             *shield.FeedClient
	invalidateDomain func(context.Context, string)
}

func (r *workerRuntime) startServices(entityReviewBaseURL string) {
	ctx := r.lifecycle.Context()
	r.lifecycle.Run("scim-delivery", func(ctx context.Context) { r.scim.Run(ctx, r.pool) })
	// Audit dispatch stays alive through its own ordered drain.
	r.auditDispatcher.Start(context.Background())
	r.auditRetention.Start(ctx)
	r.gdprRetention.Start(ctx)
	r.webhook.StartRetryWorker(ctx, r.webhookRepo)
	if r.auditSealer != nil {
		r.lifecycle.Run("audit-merkle-seal", func(ctx context.Context) { r.auditSealer.RunAllOrgs(ctx, 5*time.Minute) })
	}
	r.lifecycle.Run("wallet-status", func(ctx context.Context) { worker.RunWalletStatusMonitor(ctx, r.pool) })
	r.lifecycle.Run("entity-review", func(ctx context.Context) {
		worker.RunEntityReviewWorker(ctx, r.pool, entityReviewBaseURL)
	})
	r.lifecycle.Run("pam-rotation", func(ctx context.Context) {
		worker.RunPAMRotationWorker(ctx, r.pool, r.enc, r.pamNotifier, r.webhook)
	})
	r.lifecycle.Run("device-ca-rotation", func(ctx context.Context) {
		worker.RunDeviceCARotationWorker(ctx, r.pool, r.enc, r.webhook)
	})
}

func (r *workerRuntime) startMaintenance(
	rotateSigningKeys func(context.Context),
	domainPolicy capability.Policy,
	shieldToken func() (string, bool),
) {
	r.lifecycle.Run("signing-key-rotation", rotateSigningKeys)
	r.lifecycle.Run("entity-event-projection", func(ctx context.Context) {
		worker.RunEntityEventsProjectionWorker(ctx, r.projection)
	})
	if ir, enabled, err := ingressreconcile.NewFromEnv(r.pool, r.enc); err != nil {
		log.Error().Err(err).Msg("ingress-reconciliation: disabled — config error")
	} else if enabled {
		r.lifecycle.Run("ingress-reconciliation", func(ctx context.Context) { worker.RunIngressReconcileWorker(ctx, r.pool, ir) })
	}
	r.lifecycle.Run("domain-verification", func(ctx context.Context) {
		worker.RunDomainVerifyWorker(ctx, r.pool, net.DefaultResolver, worker.DomainVerifyOptions{
			Policy: domainPolicy, Invalidate: r.invalidateDomain,
		})
	})
	if r.feed != nil {
		if token, ok := shieldToken(); ok {
			r.feed.UpdateLicenseJWT(token)
		}
		r.feed.Start(r.lifecycle.Context())
		r.lifecycle.Run("shield-feed-refresh", func(ctx context.Context) { worker.RunShieldFeedWorker(ctx, r.feed) })
	}
}

func (r *workerRuntime) stopManagedServices() {
	r.auditRetention.Stop()
	r.gdprRetention.Stop()
	r.auditDispatcher.Stop()
}
