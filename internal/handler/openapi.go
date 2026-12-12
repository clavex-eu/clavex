package handler

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

// OpenAPI serves the embedded OpenAPI 3.1 specification.
// GET /api/v1/openapi.json
func OpenAPI(c echo.Context) error {
	data, err := openAPIDocument()
	if err != nil {
		return echo.ErrInternalServerError
	}
	return c.JSONBlob(http.StatusOK, data)
}

// OpenAPISpecification exposes the selected embedded contract to route and
// packaging checks without reading private source paths at runtime.
func OpenAPISpecification() ([]byte, error) { return openAPIDocument() }
