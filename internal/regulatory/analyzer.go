package regulatory

// analyzer.go sends spec diffs to Claude for analysis and returns a structured
// ImpactReport that maps each changed section to the relevant Clavex source
// file and line, with an urgency rating and recommended action.
//
// Prompt-caching is applied on the (large, stable) system prompt to minimise
// cost on repeated weekly calls.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// ── Report types ─────────────────────────────────────────────────────────────

// ImpactLevel represents the urgency of a regulatory change for Clavex.
type ImpactLevel string

const (
	ImpactNone     ImpactLevel = "none"
	ImpactLow      ImpactLevel = "low"
	ImpactMedium   ImpactLevel = "medium"
	ImpactHigh     ImpactLevel = "high"
	ImpactCritical ImpactLevel = "critical"
)

// Finding is a single actionable item in an impact report.
type Finding struct {
	// Section is the spec section reference, e.g. "§6.3.4" or "Section 7.2".
	Section string `json:"section"`
	// Change summarises what changed in the spec.
	Change string `json:"change"`
	// AffectedFiles lists Clavex source files impacted, relative to the repo root.
	AffectedFiles []string `json:"affected_files"`
	// Action is the recommended developer action, e.g. "Update IssueMdoc() at internal/mdoc/issuer.go:142".
	Action string `json:"action"`
	// Urgency rates the change: none / low / medium / high / critical.
	Urgency ImpactLevel `json:"urgency"`
}

// ImpactReport is the structured output produced by Claude for each spec change.
type ImpactReport struct {
	// Summary is a 1-2 sentence executive summary.
	Summary string `json:"summary"`
	// OverallImpact is the highest urgency level across all findings.
	OverallImpact ImpactLevel `json:"overall_impact"`
	// Findings is the list of individual spec changes with Clavex impact.
	Findings []Finding `json:"findings"`
}

// Report combines the ImpactReport with metadata for storage and display.
type Report struct {
	ID          string
	SourceKey   string
	DisplayName string
	NewRef      string
	DiffText    string
	ImpactReport
	ReportMD  string
	ReportRaw string
	CreatedAt time.Time
}

// ── Analyzer ─────────────────────────────────────────────────────────────────

// Analyzer uses Claude to analyse spec diffs and produce ImpactReports.
type Analyzer struct {
	apiKey string
}

// NewAnalyzer creates an Analyzer with the given Anthropic API key.
func NewAnalyzer(apiKey string) *Analyzer {
	return &Analyzer{apiKey: apiKey}
}

// Analyse sends the diff to Claude and returns a structured ImpactReport.
func (a *Analyzer) Analyse(ctx context.Context, s Source, diff string) (ImpactReport, string, error) {
	client := anthropic.NewClient(option.WithAPIKey(a.apiKey))

	systemPrompt := buildSystemPrompt(s)
	userPrompt := fmt.Sprintf(
		"Please analyse the following specification change and produce your JSON report:\n\n%s",
		diff,
	)

	// Use prompt caching on the large, stable system prompt (>1024 tokens).
	// Cache TTL defaults to 5 minutes but hits will be reused across the ~weekly
	// run window because the system prompt is identical for the same source.
	msg, err := client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     anthropic.ModelClaudeOpus4_7,
		MaxTokens: 4096,
		Thinking: anthropic.ThinkingConfigParamUnion{
			OfAdaptive: &anthropic.ThinkingConfigAdaptiveParam{},
		},
		System: []anthropic.TextBlockParam{
			{
				Text: systemPrompt,
				CacheControl: anthropic.CacheControlEphemeralParam{
					TTL: anthropic.CacheControlEphemeralTTLTTL1h,
				},
			},
		},
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(userPrompt)),
		},
	})
	if err != nil {
		return ImpactReport{}, "", fmt.Errorf("regulatory: analyse %s: Claude API error: %w", s.Key, err)
	}

	// Extract the text content from the response.
	rawText := ""
	for _, block := range msg.Content {
		if tb, ok := block.AsAny().(anthropic.TextBlock); ok {
			rawText = tb.Text
			break
		}
	}

	// Parse the JSON report from the response (may be wrapped in a code fence).
	report, err := parseImpactReport(rawText)
	if err != nil {
		return ImpactReport{}, "", fmt.Errorf("regulatory: analyse %s: parse response: %w (raw: %.200s)", s.Key, err, rawText)
	}

	md := buildMarkdownReport(s, report, diff)
	return report, md, nil
}

// ── Prompt construction ───────────────────────────────────────────────────────

const clavexFileIndex = `
Key Clavex source files for regulatory mapping:

internal/oid4w/sdjwt.go           — SD-JWT-VC issuance (SDJWTParams, IssueSDJWT, VerifyAndExtractClaims)
internal/oid4w/credential.go      — Credential issuance pipeline (IssueIdentityCredential, IssueVerifiedCredential)
internal/oid4w/verified.go        — Verified credential flow
internal/oid4w/delegation.go      — Delegated credential issuance (ARF §6.3.4), BuildDelegationJWT, ParseDelegationJWT
internal/oid4w/presentation.go    — VP verification (VerifyPresentation)
internal/oid4w/gdpr_minimization.go — GDPR Art.5(1)(c) claim minimization, DCQL/PD analysis
internal/mdoc/                    — ISO 18013-5 mdoc issuance and verification
internal/handler/oid4vci.go       — OID4VCI credential endpoint, pre-auth flow, deferred issuance, batch
internal/handler/oid4vp.go        — OID4VP verifier endpoints (request URI, response URI)
internal/handler/identity_import.go — Identity continuity / portability via OID4VP + JWKS
internal/federation/              — OpenID Federation trust chain, entity configuration, resolver
internal/handler/spid.go          — SPID SAML/OIDC bridge (Italian eID)
internal/cie/                     — CIE (Carta d'Identità Elettronica) OIDC connector
internal/handler/caep_receiver.go — CAEP (Continuous Access Evaluation Protocol) receiver
internal/models/models.go         — Data models: CredentialConfig, User, OAuthClient
internal/repository/oid4w.go      — DB queries for credential configs, offers, delegations
internal/config/                  — Server configuration
internal/db/migrations/           — SQL migrations (latest: 000153)
`

func buildSystemPrompt(s Source) string {
	return fmt.Sprintf(`You are an expert identity standards engineer and code auditor for Clavex, an OpenID/eIDAS 2.0 identity platform.

Your task: analyse a specification diff/changelog and produce a structured JSON impact report that maps each spec change to the specific Clavex source files and functions that must be updated.

**About Clavex:**
Clavex is a Go/Echo v4 server implementing OID4VCI, OID4VP, SD-JWT-VC, mdoc (ISO 18013-5), OpenID Federation, FAPI 2.0, EUDIW ARF, SPID, and CIE.  It serves EU PID issuers, digital wallet operators, and relying parties.

**Source being analysed: %s**
%s

**Clavex relevance for this source:**
%s

**Clavex file index:**
%s

**Output format (strict JSON — no prose outside the JSON block):**
Wrap the JSON in a markdown code fence with the "json" language tag.

` + "```json" + `
{
  "summary": "<1-2 sentences: what changed and why it matters>",
  "overall_impact": "<none|low|medium|high|critical>",
  "findings": [
    {
      "section": "<spec section, e.g. §6.3.4 or Section 7>",
      "change": "<concise description of the spec change>",
      "affected_files": ["<file path relative to repo root>", "..."],
      "action": "<concrete developer action, e.g. Update IssueMdoc() in internal/mdoc/issuer.go to use the new proof format>",
      "urgency": "<none|low|medium|high|critical>"
    }
  ]
}
` + "```" + `

**Urgency guide:**
- critical: breaking protocol change, wallet/verifier interop will fail without update
- high: normative change (MUST/SHALL in spec); non-conformance risks certification failure
- medium: normative change but backward-compatible, or a new SHOULD/RECOMMENDED behaviour
- low: editorial, clarification, example update, or informative change
- none: no impact on Clavex code

If the diff contains no changes relevant to Clavex, return:
` + "```json" + `
{"summary": "No Clavex-impacting changes detected.", "overall_impact": "none", "findings": []}
` + "```",
		s.DisplayName,
		s.Description,
		s.ClavexRelevance,
		clavexFileIndex,
	)
}

// ── Response parsing ──────────────────────────────────────────────────────────

func parseImpactReport(rawText string) (ImpactReport, error) {
	// Extract JSON from a code fence if present.
	jsonStr := rawText
	if idx := strings.Index(rawText, "```json"); idx >= 0 {
		jsonStr = rawText[idx+7:]
		if end := strings.Index(jsonStr, "```"); end >= 0 {
			jsonStr = jsonStr[:end]
		}
	} else if idx := strings.Index(rawText, "```"); idx >= 0 {
		jsonStr = rawText[idx+3:]
		if end := strings.Index(jsonStr, "```"); end >= 0 {
			jsonStr = jsonStr[:end]
		}
	}
	jsonStr = strings.TrimSpace(jsonStr)

	var report ImpactReport
	if err := json.Unmarshal([]byte(jsonStr), &report); err != nil {
		return ImpactReport{}, err
	}
	return report, nil
}

// ── Markdown email report ─────────────────────────────────────────────────────

func buildMarkdownReport(s Source, r ImpactReport, diff string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Regulatory Monitor — %s\n\n", s.DisplayName)
	fmt.Fprintf(&sb, "**Impact level:** %s\n\n", strings.ToUpper(string(r.OverallImpact)))
	fmt.Fprintf(&sb, "## Summary\n\n%s\n\n", r.Summary)

	if len(r.Findings) == 0 {
		sb.WriteString("No actionable changes detected for Clavex.\n")
		return sb.String()
	}

	fmt.Fprintf(&sb, "## Findings (%d)\n\n", len(r.Findings))
	for i, f := range r.Findings {
		fmt.Fprintf(&sb, "### %d. %s — `%s`\n\n", i+1, f.Section, strings.ToUpper(string(f.Urgency)))
		fmt.Fprintf(&sb, "**Change:** %s\n\n", f.Change)
		fmt.Fprintf(&sb, "**Action:** %s\n\n", f.Action)
		if len(f.AffectedFiles) > 0 {
			sb.WriteString("**Affected files:**\n")
			for _, file := range f.AffectedFiles {
				fmt.Fprintf(&sb, "- `%s`\n", file)
			}
			sb.WriteString("\n")
		}
	}

	fmt.Fprintf(&sb, "---\n\n*Generated by Clavex Regulatory Monitor — %s*\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	return sb.String()
}
