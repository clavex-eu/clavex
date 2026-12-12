package worker

import (
	"context"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	projectionWorkerInterval = 5 * time.Minute
	projectionBatchSize      = 500
	projectionEmptyRecheck   = 250 * time.Millisecond
)

// EntityProjectionWork processes an admitted page and owns its checkpoint.
type EntityProjectionWork interface {
	ProjectNextEntity(context.Context) (bool, error)
}

// RunEntityEventsProjectionWorker schedules work until ctx is cancelled.
func RunEntityEventsProjectionWorker(ctx context.Context, work EntityProjectionWork) {
	log.Info().
		Str("interval", projectionWorkerInterval.String()).
		Int("batch_size", projectionBatchSize).
		Msg("entity-events-projection-worker: started")

	// Run immediately on startup to fold any backlog that accumulated
	// while the server was down.
	runProjectionCycle(ctx, work)

	ticker := time.NewTicker(projectionWorkerInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("entity-events-projection-worker: stopping")
			return
		case <-ticker.C:
			runProjectionCycle(ctx, work)
		}
	}
}

// Keep each cycle bounded by both time and a ceiling on page attempts.
func runProjectionCycle(ctx context.Context, work EntityProjectionWork) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var committed, deferred int
	rechecked := false
	for range projectionBatchSize {
		processed, err := work.ProjectNextEntity(ctx)
		if !processed {
			// The claim has returned its connection. A single recheck lets
			// newly committed work join this cycle without changing idle cadence.
			if err == nil && committed > 0 && !rechecked {
				rechecked = true
				select {
				case <-ctx.Done():
				case <-time.After(projectionEmptyRecheck):
					if ctx.Err() == nil {
						continue
					}
				}
			}
			if err != nil && ctx.Err() == nil {
				log.Warn().Msg("entity-events-projection-worker: claim or transaction failed")
			}
			break
		}
		if err != nil {
			deferred++
		} else {
			committed++
		}
	}
	if committed+deferred > 0 {
		log.Info().Int("pages_committed", committed).Int("attempts_deferred", deferred).
			Msg("entity-events-projection-worker: cycle complete")
	}
}
