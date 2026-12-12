package regulatory

// monitor.go is the top-level orchestrator.
//
// RunOnce iterates over all DefaultSources, fetches the current version from
// each upstream, compares with the persisted state, and when a change is
// detected calls Claude for analysis and sends the report.

import (
	"context"
	"fmt"

	"github.com/rs/zerolog/log"
)

// Monitor orchestrates the regulatory change check cycle.
type Monitor struct {
	fetcher  *Fetcher
	analyzer *Analyzer
	reporter *Reporter
	state    *StateRepository
	sources  []Source
}

// NewMonitor creates a Monitor with all dependencies injected.
func NewMonitor(fetcher *Fetcher, analyzer *Analyzer, reporter *Reporter, state *StateRepository, sources []Source) *Monitor {
	return &Monitor{
		fetcher:  fetcher,
		analyzer: analyzer,
		reporter: reporter,
		state:    state,
		sources:  sources,
	}
}

// RunOnce performs one full check cycle across all sources.
// Errors for individual sources are logged but do not abort the loop.
func (m *Monitor) RunOnce(ctx context.Context) {
	log.Info().Int("sources", len(m.sources)).Msg("regulatory: starting check cycle")

	for _, src := range m.sources {
		if err := m.checkSource(ctx, src); err != nil {
			log.Error().Err(err).Str("source", src.Key).Msg("regulatory: source check failed")
		}
	}

	log.Info().Msg("regulatory: check cycle complete")
}

func (m *Monitor) checkSource(ctx context.Context, src Source) error {
	// Ensure the source row exists and get its current state.
	st, err := m.state.GetOrCreate(ctx, src)
	if err != nil {
		return fmt.Errorf("get/create state: %w", err)
	}

	lastRef := ""
	if st.LastSeenRef != nil {
		lastRef = *st.LastSeenRef
	}

	log.Debug().Str("source", src.Key).Str("last_ref", lastRef).Msg("regulatory: fetching")

	result, err := m.fetcher.Fetch(ctx, src, lastRef)
	if err != nil {
		// Mark checked (even on error) so the timestamp is updated.
		_ = m.state.MarkChecked(ctx, src.Key)
		return fmt.Errorf("fetch: %w", err)
	}

	if !result.Changed {
		if markErr := m.state.MarkChecked(ctx, src.Key); markErr != nil {
			log.Warn().Err(markErr).Str("source", src.Key).Msg("regulatory: mark checked failed")
		}
		log.Info().Str("source", src.Key).Str("ref", result.NewRef).Msg("regulatory: no change")
		return nil
	}

	log.Info().
		Str("source", src.Key).
		Str("old_ref", lastRef).
		Str("new_ref", result.NewRef).
		Msg("regulatory: change detected — analysing")

	report, reportMD, err := m.analyzer.Analyse(ctx, src, result.DiffText)
	if err != nil {
		// Persist the new ref even if analysis fails so we don't re-analyse endlessly.
		_ = m.state.MarkChanged(ctx, src.Key, result.NewRef)
		return fmt.Errorf("analyse: %w", err)
	}

	// Persist state and report.
	if err := m.state.MarkChanged(ctx, src.Key, result.NewRef); err != nil {
		log.Warn().Err(err).Str("source", src.Key).Msg("regulatory: mark changed failed")
	}

	if err := m.reporter.Deliver(ctx, src, result.NewRef, result.DiffText, report, reportMD); err != nil {
		// Non-fatal: report is in the DB even if email fails.
		log.Warn().Err(err).Str("source", src.Key).Msg("regulatory: deliver report failed")
	}

	log.Info().
		Str("source", src.Key).
		Str("impact", string(report.OverallImpact)).
		Int("findings", len(report.Findings)).
		Msg("regulatory: analysis complete")

	return nil
}
