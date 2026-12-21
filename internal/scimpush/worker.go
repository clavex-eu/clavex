package scimpush

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/metrics"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog/log"
)

const (
	senderLock  = int64(0x434c41565343494d) // "CLAVSCIM"
	maxAttempts = 6
)

var deliveryAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "clavex_scim_delivery_total",
	Help: "Committed outbound SCIM attempt outcomes or discarded superseded work.",
}, []string{"outcome"})

var deliveryAge = prometheus.NewHistogram(prometheus.HistogramOpts{
	Name:    "clavex_scim_delivery_queue_age_seconds",
	Help:    "Age of outbound SCIM work at attempt time.",
	Buckets: []float64{1, 5, 15, 60, 300, 1800, 3600, 86400},
})

var pendingSample = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "clavex_scim_pending_sample_count",
	Help: "Counts by state within a bounded sample of at most 10001 pending slots. Sum equal to 10001 signals truncation.",
}, []string{"state"})

var pendingSampleOK = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "clavex_scim_pending_sample_success",
	Help: "Whether the most recent bounded pending slot query succeeded.",
})

func init() {
	metrics.Registry().MustRegister(deliveryAttempts, deliveryAge, pendingSample, pendingSampleOK)
}

func samplePending(ctx context.Context, pool *pgxpool.Pool) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var queued, exhausted int
	err := pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE attempts < 6), count(*) FILTER (WHERE attempts = 6)
		FROM (SELECT attempts FROM identity.scim_push_pending LIMIT 10001) sample
	`).Scan(&queued, &exhausted)
	if err != nil {
		pendingSampleOK.Set(0)
		return
	}
	pendingSampleOK.Set(1)
	pendingSample.WithLabelValues("queued").Set(float64(queued))
	pendingSample.WithLabelValues("exhausted").Set(float64(exhausted))
}

// Run owns a bounded batch of sends between polls. A fleet transaction lock
// allows one in-flight request at a time and is released on connection loss.
// Cancellation rolls back unacknowledged work, which the next worker can retry.
func (p *Pusher) Run(ctx context.Context, pool *pgxpool.Pool) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var nextSample time.Time
	for ctx.Err() == nil {
		if now := time.Now(); !now.Before(nextSample) {
			samplePending(ctx, pool)
			nextSample = now.Add(30 * time.Second)
		}
		for range 16 {
			worked, err := p.deliverNext(ctx, pool)
			if err != nil && ctx.Err() == nil {
				log.Warn().Msg("SCIM delivery worker could not commit progress")
			}
			if !worked || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (p *Pusher) deliverNext(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, pushTimeout+2*time.Second)
	defer cancel()
	var worked bool
	var outcome string
	var age time.Duration
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	err = runDeliveryTx(ctx, tx, func(tx pgx.Tx) error {
		var owns bool
		err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", senderLock).Scan(&owns)
		if err != nil || !owns {
			return err
		}
		pending, err := p.repo.NextPending(ctx, tx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		worked = true
		age = time.Since(pending.QueuedAt)
		outcome, err = p.deliver(ctx, tx, pending)
		return err
	})
	if worked && err == nil {
		deliveryAttempts.WithLabelValues(outcome).Inc()
		deliveryAge.Observe(age.Seconds())
	}
	return worked, err
}

// runDeliveryTx owns tx. A cancelled send must wait for rollback before
// returning: the next sender needs the transaction-scoped fleet lock.
// The cleanup deadline does not extend the HTTP or commit budget.
func runDeliveryTx(ctx context.Context, tx pgx.Tx, send func(pgx.Tx) error) (err error) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if rollbackErr := tx.Rollback(cleanup); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			log.Warn().Msg("SCIM transaction rollback not confirmed")
			err = errors.Join(err, rollbackErr)
		}
	}()
	if err = send(tx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Pusher) deliver(ctx context.Context, tx pgx.Tx, pending repository.SCIMPending) (string, error) {
	release, err := p.repo.ReleasePending(ctx, tx, pending)
	if errors.Is(err, pgx.ErrNoRows) {
		// A new revision already owns this slot, or the destination was deleted.
		return "superseded", nil
	}
	if err != nil {
		return "", err
	}
	if release.Unavailable {
		return "superseded", p.repo.CompletePending(ctx, tx, pending, 0, 0)
	}

	subjectType := "user"
	if strings.HasPrefix(pending.Event, "group.") {
		subjectType = "group"
	}
	if release.Changed || release.InvalidCredential {
		reason := "SCIM destination changed or predates bound delivery; explicit retry required"
		if release.InvalidCredential {
			reason = "SCIM bearer token custody check failed"
		}
		if err := p.deliveryRepo.RecordAttempt(ctx, tx, repository.ScimDeliveryParams{
			ConfigID: pending.ConfigID, Event: pending.Event, SubjectID: &pending.SubjectID,
			SubjectType: subjectType, ErrorMsg: &reason,
		}); err != nil {
			return "", err
		}
		return "exhausted", p.repo.CompletePending(ctx, tx, pending, maxAttempts, 0)
	}
	sender := *p
	if release.Operator && p.operatorHTTPClient != nil {
		sender.client = p.operatorHTTPClient
	}
	requestCtx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	start := time.Now()

	send, err := sender.prepareSend(requestCtx, pending, &release)
	if err != nil {
		return "", err
	}
	if send == nil {
		return "superseded", p.repo.CompletePending(ctx, tx, pending, 0, 0)
	}
	status, sendErr := send()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	duration := int(time.Since(start).Milliseconds())
	outcome, nextAttempts, delay := "delivered", 0, 0
	var description *string
	if sendErr != nil {
		// Never persist or log URLs, response content or raw transport errors.
		message := "SCIM recipient rejected the request"
		if status == nil {
			message = "SCIM request did not return a response"
		}
		description = &message
		nextAttempts = pending.Attempts + 1
		outcome = "retry"
		if !retryable(status) || nextAttempts >= maxAttempts {
			nextAttempts = maxAttempts
			outcome = "exhausted"
		}
		delay = 15 << pending.Attempts
	}
	if err := p.deliveryRepo.RecordAttempt(ctx, tx, repository.ScimDeliveryParams{
		ConfigID: pending.ConfigID, Event: pending.Event, SubjectID: &pending.SubjectID,
		SubjectType: subjectType, HTTPStatus: status, ErrorMsg: description, DurationMS: &duration,
	}); err != nil {
		return "", err
	}
	return outcome, p.repo.CompletePending(ctx, tx, pending, nextAttempts, delay)
}

func (p *Pusher) prepareSend(ctx context.Context, pending repository.SCIMPending, release *repository.SCIMRelease) (func() (*int, error), error) {
	present := len(release.Subject) > 0
	if strings.HasPrefix(pending.Event, "group.") {
		var subject struct {
			models.Group
			Members []uuid.UUID `json:"members"`
		}
		if present {
			if err := json.Unmarshal(release.Subject, &subject); err != nil {
				return nil, err
			}
		}
		if present == (pending.Event == EventGroupDeleted) {
			return nil, nil
		}
		subject.ID, subject.OrgID = pending.SubjectID, pending.OrgID
		return func() (*int, error) {
			return p.sendGroup(ctx, &release.Config, pending.Event, &subject.Group, subject.Members)
		}, nil
	}

	user := models.User{ID: pending.SubjectID, OrgID: pending.OrgID}
	if present {
		if err := json.Unmarshal(release.Subject, &user); err != nil {
			return nil, err
		}
	}
	deactivate := pending.Event == EventUserDeactivated
	if (!present && !deactivate) || (deactivate && user.IsActive) {
		return nil, nil
	}
	return func() (*int, error) { return p.sendUser(ctx, &release.Config, pending.Event, &user) }, nil
}

func retryable(status *int) bool {
	return status == nil || *status == http.StatusRequestTimeout || *status == http.StatusTooManyRequests || *status >= 500
}
