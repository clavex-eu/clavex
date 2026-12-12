package regulatory

// sources.go defines every upstream specification source the monitor watches.
//
// Adding a new source: append an entry to DefaultSources().  The fetcher
// dispatches on source.Kind to the correct fetch implementation.


// SourceKind classifies how a source is fetched and diffed.
type SourceKind string

const (
	// KindGitHubRelease watches the latest release tag of a GitHub repository.
	// Fetch: GET /repos/{owner}/{repo}/releases/latest (GitHub REST API).
	// Diff input to Claude: release body (Markdown changelog).
	KindGitHubRelease SourceKind = "github_release"

	// KindGitHubFile watches a specific file in a GitHub repository.
	// Fetch: GET /repos/{owner}/{repo}/commits?path={file}&per_page=1.
	// Diff input: raw diff of the latest commit that touched the file.
	KindGitHubFile SourceKind = "github_file"

	// KindEURLexRSS watches an EUR-Lex RSS feed for new acts.
	// Diff input: title + summary of new RSS entries since last check.
	KindEURLexRSS SourceKind = "eurlex_rss"

	// KindHTTPETag watches an arbitrary HTTPS URL via ETag / Last-Modified.
	// Diff input: full page text (stripped) when ETag changes.
	KindHTTPETag SourceKind = "http_etag"
)

// Source describes a single upstream specification to monitor.
type Source struct {
	// Key is the unique, stable identifier used as the DB primary key.
	Key string
	// DisplayName is shown in reports and email subjects.
	DisplayName string
	// Kind controls which fetcher is used.
	Kind SourceKind
	// URL is the fetch endpoint (GitHub API URL, RSS URL, or HTTPS page URL).
	URL string
	// ExtraPath is used by KindGitHubFile to specify the file path within the repo.
	ExtraPath string
	// Description briefly explains what this spec covers (included in the Claude prompt).
	Description string
	// ClavexRelevance explains which Clavex subsystems are affected by this spec.
	// Included verbatim in the Claude system prompt to focus the analysis.
	ClavexRelevance string
}

// DefaultSources returns the canonical set of monitored specifications.
func DefaultSources() []Source {
	return []Source{
		{
			Key:         "eudiw-arf",
			DisplayName: "EUDIW ARF (Architecture & Reference Framework)",
			Kind:        KindGitHubRelease,
			URL:         "https://api.github.com/repos/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/releases/latest",
			Description: "EU Digital Identity Wallet Architecture and Reference Framework — defines mdoc, SD-JWT-VC issuance, PID provider requirements, and the EUDIW ecosystem trust model.",
			ClavexRelevance: `internal/mdoc/ (mdoc issuance, ISO 18013-5), internal/oid4w/ (SD-JWT-VC, OID4VCI, OID4VP),
internal/handler/oid4vci.go (credential endpoint), internal/handler/oid4vp.go (verifier),
internal/oid4w/delegation.go (ARF §6.3.4 delegated issuance).`,
		},
		{
			Key:         "oid4vci-spec",
			DisplayName: "OpenID for Verifiable Credential Issuance (OID4VCI)",
			Kind:        KindGitHubRelease,
			URL:         "https://api.github.com/repos/openid/OpenID4VCI/releases/latest",
			Description: "OID4VCI specification — credential endpoint, pre-authorized code flow, deferred issuance, credential offer, batch endpoint, notification endpoint.",
			ClavexRelevance: `internal/handler/oid4vci.go (all OID4VCI endpoints),
internal/oid4w/sdjwt.go (SD-JWT-VC format), internal/oid4w/credential.go,
internal/repository/oid4w.go (credential offer / deferred credential state).`,
		},
		{
			Key:         "oid4vp-spec",
			DisplayName: "OpenID for Verifiable Presentations (OID4VP)",
			Kind:        KindGitHubRelease,
			URL:         "https://api.github.com/repos/openid/openid4vp/releases/latest",
			Description: "OID4VP specification — request URI, response URI, DCQL, Presentation Exchange, VP token format, authorization response.",
			ClavexRelevance: `internal/handler/oid4vp.go (verifier endpoints),
internal/oid4w/presentation.go (VP verification), internal/oid4w/gdpr_minimization.go (DCQL/PD analysis).`,
		},
		{
			Key:         "sd-jwt-vc-spec",
			DisplayName: "SD-JWT-VC (Selective Disclosure JWT for Verifiable Credentials)",
			Kind:        KindGitHubRelease,
			URL:         "https://api.github.com/repos/oauth-wg/draft-ietf-oauth-sd-jwt-vc/releases/latest",
			Description: "SD-JWT-VC IETF draft — vct claim, typ header, holder binding, cnf.jwk, x5c, Key Binding JWT format.",
			ClavexRelevance: `internal/oid4w/sdjwt.go (SDJWTParams, IssueSDJWT, VerifyAndExtractClaims),
internal/oid4w/credential.go, internal/handler/oid4vci.go.`,
		},
		{
			Key:         "eudiw-arf-changelog",
			DisplayName: "EUDIW ARF CHANGELOG.md",
			Kind:        KindGitHubFile,
			URL:         "https://api.github.com/repos/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/commits",
			ExtraPath:   "docs/architecture-and-reference-framework/docs/CHANGELOG.md",
			Description: "Fine-grained changelog file inside the ARF repo — catches section-level changes between releases.",
			ClavexRelevance: `Same as eudiw-arf. Use this source to catch intra-release section updates
that don't trigger a new GitHub release tag.`,
		},
		{
			Key:         "eidas2-eur-lex",
			DisplayName: "eIDAS 2.0 Implementing Acts (EUR-Lex)",
			Kind:        KindEURLexRSS,
			URL:         "https://eur-lex.europa.eu/RSSCO.do?ihmlang=en&type=search&query=eidas&format=RSS",
			Description: "EUR-Lex RSS for eIDAS 2.0 implementing and delegated acts — notified body rules, PID format mandates, cross-border recognition.",
			ClavexRelevance: `internal/handler/oid4vci.go (PID provider),
internal/oid4w/credential.go (EU PID vct), internal/mdoc/ (ISO 18013-5 mDL),
internal/federation/ (trust framework), config.example.yaml (compliance settings).`,
		},
		{
			Key:         "agid-spid-rules",
			DisplayName: "AgID — Regole Tecniche SPID",
			Kind:        KindHTTPETag,
			URL:         "https://www.agid.gov.it/it/agenzia/stampa-e-comunicazione/notizie/2021/07/08/identita-digitale-aggiornate-le-regole-tecniche-spid",
			Description: "AgID technical rules for SPID — attribute format, LoA levels, metadata requirements, entity categories.",
			ClavexRelevance: `internal/handler/spid.go (SPID SAML/OIDC bridge),
internal/models/models.go (SPID attribute claims), credential configs with source_idp_type='spid'.`,
		},
		{
			Key:         "agid-cie-rules",
			DisplayName: "AgID — Regole Tecniche CIE",
			Kind:        KindHTTPETag,
			URL:         "https://www.agid.gov.it/it/piattaforme/cie",
			Description: "AgID technical rules for CIE (Carta d'Identità Elettronica) — OIDC profile, LoA High assurance, IT-Wallet integration.",
			ClavexRelevance: `internal/cie/ (CIE OIDC connector), internal/handler/caep_receiver.go (CAEP from CIE IDP),
credential configs with source_idp_type='cie', ARF PID via CIE (seed-cie-wallet preset).`,
		},
	}
}

