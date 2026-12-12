package regulatory

// fetcher.go fetches the current version fingerprint and diff text from each
// source kind, returning:
//   - the new ref (SHA / tag / ETag) — if it differs from lastRef, an analysis is triggered
//   - the diff text to pass to Claude for analysis
//
// All HTTP requests must respect the GitHub rate-limit and use the provided
// token when available.  Non-GitHub requests must follow redirects and handle
// gzip transparently (net/http does both by default).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// FetchResult is returned by Fetch.
type FetchResult struct {
	// NewRef is the current fingerprint (release tag, commit SHA, ETag, etc.).
	NewRef string
	// DiffText is the human-readable change description to pass to Claude.
	// Empty when Changed == false.
	DiffText string
	// Changed is true when NewRef != lastRef.
	Changed bool
}

// Fetcher fetches version information and diffs for monitored sources.
type Fetcher struct {
	hc          *http.Client
	githubToken string
}

// NewFetcher creates a Fetcher.
func NewFetcher(githubToken string) *Fetcher {
	return &Fetcher{
		hc: &http.Client{
			Timeout: 30 * time.Second,
		},
		githubToken: githubToken,
	}
}

// Fetch returns the FetchResult for source s.
// lastRef is the previously-seen fingerprint (empty string on first run).
func (f *Fetcher) Fetch(ctx context.Context, s Source, lastRef string) (FetchResult, error) {
	switch s.Kind {
	case KindGitHubRelease:
		return f.fetchGitHubRelease(ctx, s, lastRef)
	case KindGitHubFile:
		return f.fetchGitHubFile(ctx, s, lastRef)
	case KindEURLexRSS:
		return f.fetchEURLexRSS(ctx, s, lastRef)
	case KindHTTPETag:
		return f.fetchHTTPETag(ctx, s, lastRef)
	default:
		return FetchResult{}, fmt.Errorf("regulatory: unknown source kind %q", s.Kind)
	}
}

// ── GitHub Release ────────────────────────────────────────────────────────────

type ghRelease struct {
	TagName string `json:"tag_name"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

func (f *Fetcher) fetchGitHubRelease(ctx context.Context, s Source, lastRef string) (FetchResult, error) {
	var rel ghRelease
	if err := f.ghGet(ctx, s.URL, &rel); err != nil {
		return FetchResult{}, err
	}
	if rel.TagName == "" {
		return FetchResult{}, fmt.Errorf("regulatory: %s: no tag_name in release response", s.Key)
	}
	if rel.TagName == lastRef {
		return FetchResult{NewRef: lastRef, Changed: false}, nil
	}
	diff := fmt.Sprintf("## %s — new release %s\n\nURL: %s\n\n%s", s.DisplayName, rel.TagName, rel.HTMLURL, rel.Body)
	return FetchResult{NewRef: rel.TagName, DiffText: diff, Changed: true}, nil
}

// ── GitHub File (watch a specific file path for new commits) ──────────────────

type ghCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
	} `json:"commit"`
	HTMLURL string `json:"html_url"`
}

func (f *Fetcher) fetchGitHubFile(ctx context.Context, s Source, lastRef string) (FetchResult, error) {
	endpoint := s.URL + "?path=" + s.ExtraPath + "&per_page=1"
	var commits []ghCommit
	if err := f.ghGet(ctx, endpoint, &commits); err != nil {
		return FetchResult{}, err
	}
	if len(commits) == 0 {
		return FetchResult{NewRef: lastRef, Changed: false}, nil
	}
	latest := commits[0]
	if latest.SHA == lastRef {
		return FetchResult{NewRef: lastRef, Changed: false}, nil
	}

	// Fetch the unified patch for this commit.
	diffText, err := f.rawGet(ctx, "https://github.com/"+extractGHRepoPath(s.URL)+"/commit/"+latest.SHA+".patch")
	if err != nil {
		// Non-fatal: use the commit message as diff text.
		diffText = fmt.Sprintf("Commit %s: %s\n%s", latest.SHA, latest.Commit.Message, latest.HTMLURL)
	}
	// Limit diff to 12 KB to stay within Claude token budget.
	if len(diffText) > 12*1024 {
		diffText = diffText[:12*1024] + "\n... (truncated)"
	}
	diff := fmt.Sprintf("## %s — new commit %s\n\nFile: %s\n%s", s.DisplayName, latest.SHA[:8], s.ExtraPath, diffText)
	return FetchResult{NewRef: latest.SHA, DiffText: diff, Changed: true}, nil
}

// extractGHRepoPath derives "owner/repo" from a GitHub API URL like
// "https://api.github.com/repos/owner/repo/commits".
func extractGHRepoPath(apiURL string) string {
	// https://api.github.com/repos/owner/repo/commits  →  owner/repo
	trimmed := strings.TrimPrefix(apiURL, "https://api.github.com/repos/")
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return trimmed
}

// ── EUR-Lex RSS ───────────────────────────────────────────────────────────────

func (f *Fetcher) fetchEURLexRSS(ctx context.Context, s Source, lastRef string) (FetchResult, error) {
	body, err := f.rawGet(ctx, s.URL)
	if err != nil {
		return FetchResult{}, err
	}
	// Use a fingerprint of the first 2 KB of the RSS body as a cheap change detector.
	sample := body
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	newRef := sha256Short(sample)
	if newRef == lastRef {
		return FetchResult{NewRef: lastRef, Changed: false}, nil
	}

	// Strip XML tags for a readable diff summary.
	stripped := stripXML(body)
	if len(stripped) > 8*1024 {
		stripped = stripped[:8*1024] + "\n... (truncated)"
	}
	diff := fmt.Sprintf("## %s — new acts detected\n\n%s", s.DisplayName, stripped)
	return FetchResult{NewRef: newRef, DiffText: diff, Changed: true}, nil
}

// ── Generic HTTPS URL (ETag-based) ───────────────────────────────────────────

func (f *Fetcher) fetchHTTPETag(ctx context.Context, s Source, lastRef string) (FetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return FetchResult{}, err
	}
	req.Header.Set("User-Agent", "clavex-regulatory-monitor/1.0")

	resp, err := f.hc.Do(req)
	if err != nil {
		return FetchResult{}, fmt.Errorf("regulatory: %s: GET %s: %w", s.Key, s.URL, err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return FetchResult{}, err
	}

	// Use ETag header if available, otherwise hash the body.
	newRef := resp.Header.Get("ETag")
	if newRef == "" || newRef == `""` {
		newRef = sha256Short(string(bodyBytes))
	}
	if newRef == lastRef {
		return FetchResult{NewRef: lastRef, Changed: false}, nil
	}

	body := stripHTML(string(bodyBytes))
	if len(body) > 8*1024 {
		body = body[:8*1024] + "\n... (truncated)"
	}
	diff := fmt.Sprintf("## %s — page content updated\n\nURL: %s\n\n%s", s.DisplayName, s.URL, body)
	return FetchResult{NewRef: newRef, DiffText: diff, Changed: true}, nil
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

func (f *Fetcher) ghGet(ctx context.Context, url string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "clavex-regulatory-monitor/1.0")
	if f.githubToken != "" {
		req.Header.Set("Authorization", "Bearer "+f.githubToken)
	}

	resp, err := f.hc.Do(req)
	if err != nil {
		return fmt.Errorf("regulatory: GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("regulatory: GET %s: status %d: %s", url, resp.StatusCode, body)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (f *Fetcher) rawGet(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "clavex-regulatory-monitor/1.0")
	if f.githubToken != "" && strings.Contains(url, "github.com") {
		req.Header.Set("Authorization", "Bearer "+f.githubToken)
	}

	resp, err := f.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("regulatory: GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return string(b), err
}

// ── Text helpers ──────────────────────────────────────────────────────────────

// sha256Short is implemented in util.go.

// stripXML removes all XML/HTML tags, returning plain text.
func stripXML(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
			b.WriteRune(' ')
		case !inTag:
			b.WriteRune(r)
		}
	}
	words := strings.Fields(b.String())
	return strings.Join(words, " ")
}

// stripHTML is an alias for stripXML (HTML is a superset).
func stripHTML(s string) string { return stripXML(s) }
