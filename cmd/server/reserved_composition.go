package main

import (
	"github.com/clavex-eu/clavex/internal/worker"
	"github.com/jackc/pgx/v5/pgxpool"
)

func startReservedWorkers(_ *worker.Lifecycle, _ *pgxpool.Pool) {}
