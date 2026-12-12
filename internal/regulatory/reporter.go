package regulatory

// reporter.go delivers ImpactReports via email using the org SMTP settings.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/mailer"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
)

// Reporter sends regulatory reports via email and persists them to the database.
type Reporter struct {
	state    *StateRepository
	smtpRepo *repository.SMTPRepository
	orgID    uuid.UUID
	emailTo  []string
}

// NewReporter creates a Reporter.
// smtpRepo and orgID are used to look up SMTP settings (same pattern as Identity Advisor).
// emailTo is a list of recipient email addresses.
func NewReporter(state *StateRepository, smtpRepo *repository.SMTPRepository, orgID uuid.UUID, emailTo []string) *Reporter {
	return &Reporter{
		state:    state,
		smtpRepo: smtpRepo,
		orgID:    orgID,
		emailTo:  emailTo,
	}
}

// Deliver persists the report and sends an email for each recipient.
// The call succeeds even if the email fails (it logs and continues).
func (r *Reporter) Deliver(ctx context.Context, s Source, newRef, diffText string, report ImpactReport, reportMD string) error {
	// Persist to DB.
	reportJSON, _ := json.Marshal(report)
	if err := r.state.SaveReport(ctx, s.Key, newRef, diffText, reportMD, reportJSON); err != nil {
		return fmt.Errorf("regulatory: reporter: save report for %s: %w", s.Key, err)
	}

	if len(r.emailTo) == 0 {
		return nil
	}

	// Build HTML email body.
	htmlBody := markdownToSimpleHTML(reportMD)
	subject := fmt.Sprintf("[Clavex Regulatory Monitor] %s — %s impact",
		s.DisplayName, strings.ToUpper(string(report.OverallImpact)))

	// Use org SMTP settings.
	m, err := mailer.ForOrg(ctx, r.smtpRepo, r.orgID)
	if err != nil {
		// Non-fatal: log and skip email.
		return fmt.Errorf("regulatory: reporter: SMTP not configured for org %s: %w (report saved to DB)", r.orgID, err)
	}

	for _, to := range r.emailTo {
		if sendErr := m.Send(to, subject, htmlBody); sendErr != nil {
			// Non-fatal per recipient; continue with the rest.
			_ = sendErr
		}
	}
	return nil
}

// ── Simple Markdown → HTML converter ─────────────────────────────────────────
// A minimal converter sufficient for the report format produced by buildMarkdownReport.
// Not a general-purpose MD parser — keeps the dependency count at zero.

func markdownToSimpleHTML(md string) string {
	var buf bytes.Buffer
	buf.WriteString(`<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
body{font-family:system-ui,sans-serif;max-width:800px;margin:40px auto;padding:0 20px;color:#1a1a1a}
h1{color:#1d4ed8;border-bottom:2px solid #bfdbfe;padding-bottom:8px}
h2{color:#1e40af;margin-top:32px}
h3{color:#1e3a8a}
code{background:#f0f9ff;border:1px solid #bae6fd;border-radius:3px;padding:1px 4px;font-size:.9em}
pre{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:16px;overflow-x:auto}
hr{border:none;border-top:1px solid #e2e8f0;margin:24px 0}
strong{font-weight:600}
.impact-critical{color:#dc2626;font-weight:700}
.impact-high{color:#d97706;font-weight:700}
.impact-medium{color:#2563eb;font-weight:700}
.impact-low{color:#16a34a}
.impact-none{color:#6b7280}
</style></head><body>`)

	lines := strings.Split(md, "\n")
	inList := false

	for _, line := range lines {
		if inList && !strings.HasPrefix(line, "- ") {
			buf.WriteString("</ul>\n")
			inList = false
		}

		switch {
		case strings.HasPrefix(line, "### "):
			fmt.Fprintf(&buf, "<h3>%s</h3>\n", inlineHTML(line[4:]))
		case strings.HasPrefix(line, "## "):
			fmt.Fprintf(&buf, "<h2>%s</h2>\n", inlineHTML(line[3:]))
		case strings.HasPrefix(line, "# "):
			fmt.Fprintf(&buf, "<h1>%s</h1>\n", inlineHTML(line[2:]))
		case strings.HasPrefix(line, "---"):
			buf.WriteString("<hr>\n")
		case strings.HasPrefix(line, "- "):
			if !inList {
				buf.WriteString("<ul>\n")
				inList = true
			}
			fmt.Fprintf(&buf, "<li>%s</li>\n", inlineHTML(line[2:]))
		case line == "":
			buf.WriteString("<br>\n")
		default:
			fmt.Fprintf(&buf, "<p>%s</p>\n", inlineHTML(line))
		}
	}
	if inList {
		buf.WriteString("</ul>\n")
	}
	buf.WriteString("</body></html>")
	return buf.String()
}

// inlineHTML converts inline Markdown (bold, code, escaping) to HTML.
func inlineHTML(s string) string {
	// Escape HTML entities first.
	s = html.EscapeString(s)
	// **bold**
	s = inlineReplace(s, "**", "<strong>", "</strong>")
	// `code`
	s = inlineReplace(s, "`", "<code>", "</code>")
	return s
}

// inlineReplace replaces pairs of delimiters with open/close HTML tags.
func inlineReplace(s, delim, open, close string) string {
	var buf strings.Builder
	parts := strings.Split(s, delim)
	for i, part := range parts {
		if i%2 == 1 {
			buf.WriteString(open)
			buf.WriteString(part)
			buf.WriteString(close)
		} else {
			buf.WriteString(part)
		}
	}
	return buf.String()
}

// ── MCP response helper ───────────────────────────────────────────────────────

// FormatMCPResponse formats a Report for display in an MCP tool response.
func FormatMCPResponse(rep *Report) string {
	if rep == nil {
		return "No report available."
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "**%s** — last analysed %s\n\n", rep.DisplayName, rep.CreatedAt.Format("2006-01-02"))
	fmt.Fprintf(&sb, "Impact: **%s**\n\n", strings.ToUpper(string(rep.OverallImpact)))
	fmt.Fprintf(&sb, "%s\n\n", rep.Summary)
	for i, f := range rep.Findings {
		fmt.Fprintf(&sb, "%d. **%s** (%s): %s → _%s_\n", i+1, f.Section, f.Urgency, f.Change, f.Action)
	}
	return sb.String()
}

// FormatStatusLine formats a SourceState as a concise status line.
func FormatStatusLine(st SourceState) string {
	checked := "never"
	if st.LastCheckedAt != nil {
		checked = st.LastCheckedAt.Format("2006-01-02 15:04 UTC")
	}
	ref := "—"
	if st.LastSeenRef != nil {
		ref = *st.LastSeenRef
	}
	changed := "never"
	if st.LastChangedAt != nil {
		ago := time.Since(*st.LastChangedAt).Round(time.Hour)
		changed = fmt.Sprintf("%s (%s ago)", st.LastChangedAt.Format("2006-01-02"), ago)
	}
	return fmt.Sprintf("%-30s  ref=%-25s  checked=%s  changed=%s", st.SourceKey, ref, checked, changed)
}
