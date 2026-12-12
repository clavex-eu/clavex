package server

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

func registerReservedSystem(_ *echo.Echo, _ *pgxpool.Pool)        {}
func registerReservedOrganization(_ *echo.Group, _ *pgxpool.Pool) {}
