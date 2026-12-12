package regulatory

// state.go manages persistent monitor state in the database.
//
// Each source has a row in regulatory_monitor_sources with:
//   - last_seen_ref   — the latest commit SHA / release tag / ETag seen
//   - last_checked_at — when the worker last polled the source
//   - last_changed_at — when the source last changed (trigger for analysis)

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SourceState is a row from regulatory_monitor_sources.
type SourceState struct {
	SourceKey     string
	DisplayName   string
	LastSeenRef   *string
	LastCheckedAt *time.Time
	LastChangedAt *time.Time
}

// StateRepository handles reads and writes to the monitor state tables.
type StateRepository struct {
	pool *pgxpool.Pool
}

// NewStateRepository creates a StateRepository.
func NewStateRepository(pool *pgxpool.Pool) *StateRepository {
	return &StateRepository{pool: pool}
}

// GetOrCreate returns the current state for a source, inserting a row if none exists.
func (r *StateRepository) GetOrCreate(ctx context.Context, s Source) (SourceState, error) {
	const q = `
		INSERT INTO regulatory_monitor_sources (source_key, display_name)
		VALUES ($1, $2)
		ON CONFLICT (source_key) DO UPDATE
			SET display_name = EXCLUDED.display_name,
			    updated_at   = NOW()
		RETURNING source_key, display_name, last_seen_ref, last_checked_at, last_changed_at
	`
	row := r.pool.QueryRow(ctx, q, s.Key, s.DisplayName)
	var st SourceState
	if err := row.Scan(&st.SourceKey, &st.DisplayName, &st.LastSeenRef, &st.LastCheckedAt, &st.LastChangedAt); err != nil {
		return SourceState{}, err
	}
	return st, nil
}

// MarkChecked records that the source was polled but has NOT changed.
func (r *StateRepository) MarkChecked(ctx context.Context, sourceKey string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE regulatory_monitor_sources
		SET last_checked_at = NOW(), updated_at = NOW()
		WHERE source_key = $1
	`, sourceKey)
	return err
}

// MarkChanged records that the source was polled and HAS changed.
// newRef is the new commit SHA / release tag / ETag.
func (r *StateRepository) MarkChanged(ctx context.Context, sourceKey, newRef string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE regulatory_monitor_sources
		SET last_seen_ref    = $2,
		    last_checked_at  = NOW(),
		    last_changed_at  = NOW(),
		    updated_at       = NOW()
		WHERE source_key = $1
	`, sourceKey, newRef)
	return err
}

// SaveReport persists a Claude-generated analysis report for a source.
func (r *StateRepository) SaveReport(ctx context.Context, sourceKey, newRef, diffText, reportMD string, reportJSON []byte) error {
	_, err := r.pool.Exec(ctx, `
		INSERT INTO regulatory_monitor_reports
			(source_key, new_ref, diff_text, report_json, report_md)
		VALUES ($1, $2, $3, $4, $5)
	`, sourceKey, newRef, diffText, reportJSON, reportMD)
	return err
}

// LatestReport returns the most recent report for a source key, or (nil, nil) if none.
func (r *StateRepository) LatestReport(ctx context.Context, sourceKey string) (*Report, error) {
	const q = `
		SELECT r.id::text, r.source_key, r.new_ref, r.diff_text,
		       r.report_json, r.report_md, r.created_at,
		       s.display_name
		FROM regulatory_monitor_reports r
		JOIN regulatory_monitor_sources s ON s.source_key = r.source_key
		WHERE r.source_key = $1
		ORDER BY r.created_at DESC
		LIMIT 1
	`
	row := r.pool.QueryRow(ctx, q, sourceKey)

	var rep Report
	var reportJSON []byte
	if err := row.Scan(
		&rep.ID, &rep.SourceKey, &rep.NewRef, &rep.DiffText,
		&reportJSON, &rep.ReportMD, &rep.CreatedAt, &rep.DisplayName,
	); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}

	if len(reportJSON) > 0 {
		rep.ReportRaw = string(reportJSON)
	}
	return &rep, nil
}

// AllSourceStates returns the current state of every tracked source.
func (r *StateRepository) AllSourceStates(ctx context.Context) ([]SourceState, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT source_key, display_name, last_seen_ref, last_checked_at, last_changed_at
		FROM regulatory_monitor_sources
		ORDER BY source_key
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var states []SourceState
	for rows.Next() {
		var st SourceState
		if err := rows.Scan(&st.SourceKey, &st.DisplayName, &st.LastSeenRef, &st.LastCheckedAt, &st.LastChangedAt); err != nil {
			return nil, err
		}
		states = append(states, st)
	}
	return states, rows.Err()
}
