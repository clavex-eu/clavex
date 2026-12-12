package server

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

// M1.1 public composition excludes provisioning at compile time. This profile
// is not a distributable server: other SaaS slices remain unisolated.
func cloudProvisioningHandler(_ *pgxpool.Pool) echo.HandlerFunc { return nil }
