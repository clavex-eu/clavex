package handler

import "embed"

// Only the accepted public documentation contract is embedded in this pilot.
// This does not certify the other, still-unisolated runtime slices.
//
//go:embed spec/openapi.json
var openapiFS embed.FS

func openAPIDocument() ([]byte, error) { return openapiFS.ReadFile("spec/openapi.json") }
