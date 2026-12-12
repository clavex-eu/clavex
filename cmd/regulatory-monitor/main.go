// Command regulatory-monitor is the Clavex AI Regulatory Change Monitor.
//
// It runs in two modes:
//
//  1. Scheduler mode (default): polls all monitored specification sources on the
//     configured interval (default 168 h = 1 week).  When a source has changed,
//     Claude analyses the diff and produces an actionable report that is:
//     - persisted to the database (regulatory_monitor_reports table)
//     - emailed to REGULATORY_MONITOR_EMAIL_TO recipients
//
//  2. MCP STDIO mode (REGULATORY_MONITOR_MCP=1): exposes three JSON-RPC 2.0
//     tools over stdin/stdout for use as an MCP server:
//     - clavex_regulatory_check_now    — trigger an immediate check
//     - clavex_regulatory_latest_report — return the latest report per source
//     - clavex_regulatory_source_status — return polling status per source
//
// Configuration (environment variables):
//
//	REGULATORY_MONITOR_DB_DSN         Postgres DSN (required)
//	REGULATORY_MONITOR_ANTHROPIC_KEY  Anthropic API key (required)
//	REGULATORY_MONITOR_GITHUB_TOKEN   GitHub PAT for higher rate limits (optional)
//	REGULATORY_MONITOR_EMAIL_TO       comma-separated recipient emails (optional)
//	REGULATORY_MONITOR_ORG_ID         Clavex org UUID for SMTP config lookup (required when EMAIL_TO set)
//	REGULATORY_MONITOR_INTERVAL       check interval, e.g. "168h" (default: "168h")
//	REGULATORY_MONITOR_MCP            set to "1" to start in MCP STDIO mode
package main

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/clavex-eu/clavex/internal/regulatory"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func main() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})

	dsn := requireEnv("REGULATORY_MONITOR_DB_DSN")
	anthropicKey := requireEnv("REGULATORY_MONITOR_ANTHROPIC_KEY")
	githubToken := env("REGULATORY_MONITOR_GITHUB_TOKEN", "")
	emailToRaw := env("REGULATORY_MONITOR_EMAIL_TO", "")
	orgIDRaw := env("REGULATORY_MONITOR_ORG_ID", "")
	intervalStr := env("REGULATORY_MONITOR_INTERVAL", "168h")
	mcpMode := env("REGULATORY_MONITOR_MCP", "") == "1"

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// ── Database ────────────────────────────────────────────────────────────
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatal().Err(err).Msg("regulatory-monitor: connect to database")
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatal().Err(err).Msg("regulatory-monitor: ping database")
	}

	// ── Repositories ─────────────────────────────────────────────────────────
	stateRepo := regulatory.NewStateRepository(pool)
	smtpRepo := repository.NewSMTPRepository(pool)

	// ── Email recipients ─────────────────────────────────────────────────────
	var emailTo []string
	if emailToRaw != "" {
		for _, addr := range strings.Split(emailToRaw, ",") {
			if t := strings.TrimSpace(addr); t != "" {
				emailTo = append(emailTo, t)
			}
		}
	}

	var orgID uuid.UUID
	if len(emailTo) > 0 {
		if orgIDRaw == "" {
			log.Fatal().Msg("regulatory-monitor: REGULATORY_MONITOR_ORG_ID required when EMAIL_TO is set")
		}
		if orgID, err = uuid.Parse(orgIDRaw); err != nil {
			log.Fatal().Err(err).Str("org_id", orgIDRaw).Msg("regulatory-monitor: invalid ORG_ID")
		}
	}

	// ── Build monitor ─────────────────────────────────────────────────────────
	fetcher := regulatory.NewFetcher(githubToken)
	analyzer := regulatory.NewAnalyzer(anthropicKey)
	reporter := regulatory.NewReporter(stateRepo, smtpRepo, orgID, emailTo)
	monitor := regulatory.NewMonitor(fetcher, analyzer, reporter, stateRepo, regulatory.DefaultSources())

	// ── Mode dispatch ─────────────────────────────────────────────────────────
	if mcpMode {
		log.Info().Msg("regulatory-monitor: starting MCP STDIO server")
		runMCPServer(ctx, monitor, stateRepo)
		return
	}

	// Scheduler mode.
	interval, err := time.ParseDuration(intervalStr)
	if err != nil {
		log.Fatal().Err(err).Str("interval", intervalStr).Msg("regulatory-monitor: invalid interval")
	}

	log.Info().
		Str("interval", interval.String()).
		Int("sources", len(regulatory.DefaultSources())).
		Strs("email_to", emailTo).
		Msg("regulatory-monitor: scheduler starting")

	// Run immediately on startup so the first check doesn't wait a full interval.
	monitor.RunOnce(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			monitor.RunOnce(ctx)
		case <-ctx.Done():
			log.Info().Msg("regulatory-monitor: shutting down")
			return
		}
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func env(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func requireEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatal().Str("var", key).Msg("regulatory-monitor: required env var is not set")
	}
	return v
}
