package server

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

func cloudBillingEventHandler(_ *pgxpool.Pool) echo.HandlerFunc             { return nil }
func cloudBillingViewHandler(_ *pgxpool.Pool) echo.HandlerFunc              { return nil }
func startReservedBilling(_ context.Context, _ *pgxpool.Pool, _ *echo.Echo) {}
