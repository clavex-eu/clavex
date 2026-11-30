package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const sentinelIngestionMode = "logs_ingestion"

var (
	sentinelEndpointName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.[a-z0-9][a-z0-9-]{0,62}\.ingest\.monitor\.azure\.com$`)
	sentinelResourceID   = regexp.MustCompile(`^dcr-[a-f0-9]{32}$`)
	sentinelStreamName   = regexp.MustCompile(`^Custom-[A-Za-z0-9_]{1,63}$`)
	sentinelReference    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// SentinelUsesIngestion identifies configurations explicitly moved to Azure
// Monitor Logs Ingestion. An absent delivery mode retains the existing sink.
func SentinelUsesIngestion(config map[string]interface{}) bool {
	return stringOrEmpty(config["delivery"]) == sentinelIngestionMode
}

type sentinelDestination struct {
	Endpoint string `json:"ingestion_endpoint"`
	Rule     string `json:"dcr_immutable_id"`
	Stream   string `json:"stream"`
}

type sentinelCredential struct {
	sentinelDestination
	OrgID        uuid.UUID `json:"org_id"`
	TenantID     uuid.UUID `json:"tenant_id"`
	ClientID     uuid.UUID `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
}

type sentinelIngestionSink struct {
	credential sentinelCredential
	client     *http.Client
}

func newSentinelIngestionSink(cfg SinkConfig) (Sink, error) {
	root := os.Getenv("CLAVEX_SENTINEL_CREDENTIAL_DIRECTORY")
	ref := stringOrEmpty(cfg.Config["credential_ref"])
	destination := sentinelDestination{
		Endpoint: stringOrEmpty(cfg.Config["ingestion_endpoint"]),
		Rule:     stringOrEmpty(cfg.Config["dcr_immutable_id"]),
		Stream:   stringOrEmpty(cfg.Config["stream"]),
	}
	if !filepath.IsAbs(root) || cfg.OrgID == uuid.Nil || !sentinelReference.MatchString(ref) || !validSentinelDestination(destination) {
		return nil, errors.New("sentinel ingestion: invalid destination or credential reference")
	}

	// Only the deployment operator controls this directory. The admin API
	// supplies an opaque reference and never receives the credential contents.
	file, err := os.Open(filepath.Join(root, cfg.OrgID.String(), ref+".json"))
	if err != nil {
		return nil, errors.New("sentinel ingestion: credential unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16<<10 {
		return nil, errors.New("sentinel ingestion: invalid credential file")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 16<<10))
	decoder.DisallowUnknownFields()
	var credential sentinelCredential
	if err := decoder.Decode(&credential); err != nil {
		return nil, errors.New("sentinel ingestion: invalid credential file")
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, errors.New("sentinel ingestion: invalid credential file")
	}
	if credential.OrgID != cfg.OrgID || credential.sentinelDestination != destination ||
		credential.TenantID == uuid.Nil || credential.ClientID == uuid.Nil || credential.ClientSecret == "" {
		return nil, errors.New("sentinel ingestion: credential is not authorized for this destination")
	}
	return &sentinelIngestionSink{credential: credential, client: sentinelHTTPClient}, nil
}

// Share the transport across dispatcher deliveries and retries. The two
// HTTPS requests use the same redirect policy and the worker's cancellation.
var sentinelHTTPClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}()

func validSentinelDestination(destination sentinelDestination) bool {
	endpoint, err := url.Parse(destination.Endpoint)
	if err != nil || endpoint.Scheme != "https" || !sentinelEndpointName.MatchString(endpoint.Host) ||
		endpoint.User != nil || (endpoint.Path != "" && endpoint.Path != "/") ||
		endpoint.RawPath != "" || endpoint.RawQuery != "" || endpoint.ForceQuery ||
		endpoint.Fragment != "" || !sentinelResourceID.MatchString(destination.Rule) ||
		!sentinelStreamName.MatchString(destination.Stream) {
		return false
	}
	return destination.Endpoint == "https://"+endpoint.Host
}

func (s *sentinelIngestionSink) Type() string { return "sentinel" }

func (s *sentinelIngestionSink) Send(ctx context.Context, event *Event) error {
	credential := s.credential
	tokens, err := s.accessToken(ctx)
	if err != nil {
		return err
	}
	body, err := sentinelRecords(event)
	if err != nil {
		return errors.New("sentinel ingestion: encode event")
	}
	target := credential.Endpoint + "/dataCollectionRules/" + credential.Rule + "/streams/" +
		credential.Stream + "?api-version=2023-01-01"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("sentinel ingestion: construct request")
	}
	req.Header.Set("Authorization", "Bearer "+tokens)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return errors.New("sentinel ingestion: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("sentinel ingestion: response %d", resp.StatusCode)
	}
	return nil
}

func (s *sentinelIngestionSink) accessToken(ctx context.Context) (string, error) {
	credential := s.credential
	form := url.Values{
		"client_id": {credential.ClientID.String()}, "client_secret": {credential.ClientSecret},
		"grant_type": {"client_credentials"}, "scope": {"https://monitor.azure.com/.default"},
	}
	tokenURL := "https://login.microsoftonline.com/" + credential.TenantID.String() + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("sentinel ingestion: construct token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", errors.New("sentinel ingestion: token request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sentinel ingestion: token response %d", resp.StatusCode)
	}
	var token struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&token); err != nil ||
		!strings.EqualFold(token.TokenType, "Bearer") || token.AccessToken == "" ||
		strings.ContainsAny(token.AccessToken, " \t\r\n") {
		return "", errors.New("sentinel ingestion: invalid token response")
	}
	return token.AccessToken, nil
}
