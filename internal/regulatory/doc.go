// Package regulatory implements the AI Regulatory Change Monitor.
//
// The monitor polls upstream specification sources on a weekly schedule.
// When a source has changed since the last check, the diff is analysed by
// Claude to produce a structured, actionable report:
//
//	"The new ARF §6.3.4 changes the mdoc delegation proof format —
//	 Clavex must update IssueMdoc() in internal/mdoc/issuer.go:142"
//
// Reports are delivered via email (using the org SMTP settings) and exposed
// as the `clavex_regulatory_monitor` MCP tool so assistants can query the
// latest regulatory status of the Clavex installation on demand.
package regulatory
