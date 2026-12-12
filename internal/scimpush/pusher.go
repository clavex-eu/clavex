// Package scimpush implements outbound SCIM 2.0 provisioning.
// When a user or group is created, updated, or deactivated in Clavex, the
// Pusher fans the event out to every active external directory — turning
// Clavex into a bidirectional identity sync hub.
package scimpush

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/safehttp"
	"github.com/google/uuid"
)

const (
	// User events
	EventUserCreated     = "user.created"
	EventUserUpdated     = "user.updated"
	EventUserDeactivated = "user.deactivated"

	// Group events — for hub-and-spoke group membership sync
	EventGroupCreated = "group.created"
	EventGroupUpdated = "group.updated"
	EventGroupDeleted = "group.deleted"

	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimSchema      = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimPatchOp     = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	pushTimeout     = 10 * time.Second
)

// AllEvents is the complete set of event names accepted in enabled_events.
var AllEvents = []string{
	EventUserCreated, EventUserUpdated, EventUserDeactivated,
	EventGroupCreated, EventGroupUpdated, EventGroupDeleted,
}

// Pusher sends outbound SCIM requests to configured external directories.
type Pusher struct {
	repo               *repository.ScimPushRepository
	deliveryRepo       *repository.ScimPushDeliveryRepository
	client             *http.Client
	operatorHTTPClient *http.Client
}

// New creates a Pusher with a strict SSRF-safe HTTP client.
func New(configs *repository.ScimPushRepository, deliveries *repository.ScimPushDeliveryRepository) *Pusher {
	return &Pusher{
		repo: configs, deliveryRepo: deliveries,
		client: exactRecipientClient(safehttp.Client(pushTimeout, false)),
	}
}

// WithOperatorHTTPClient preserves the existing optional policy for inbound
// SCIM. Admin mutations and retries without proven origin use the strict client.
func (p *Pusher) WithOperatorHTTPClient(c *http.Client) *Pusher {
	p.operatorHTTPClient = exactRecipientClient(c)
	return p
}

// A configured recipient is the destination. Do not follow a response that
// instructs the HTTP client to transmit the same payload elsewhere.
func exactRecipientClient(client *http.Client) *http.Client {
	if client == nil {
		return nil
	}
	exact := *client
	exact.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &exact
}

// sendUser routes a user event to the correct HTTP verb and returns the HTTP
// status code (nil on network error) and any error.
func (p *Pusher) sendUser(ctx context.Context, cfg *models.ScimPushConfig, event string, user *models.User) (*int, error) {
	switch event {
	case EventUserCreated, EventUserUpdated:
		return p.putUser(ctx, cfg, user)
	case EventUserDeactivated:
		return p.deactivateUser(ctx, cfg, user)
	default:
		return nil, fmt.Errorf("unhandled event: %s", event)
	}
}

// sendGroup routes a group event.
func (p *Pusher) sendGroup(ctx context.Context, cfg *models.ScimPushConfig, event string, group *models.Group, memberIDs []uuid.UUID) (*int, error) {
	switch event {
	case EventGroupCreated, EventGroupUpdated:
		return p.putGroup(ctx, cfg, group, memberIDs)
	case EventGroupDeleted:
		return p.deleteGroup(ctx, cfg, group)
	default:
		return nil, fmt.Errorf("unhandled event: %s", event)
	}
}

// putUser sends a SCIM PUT /Users/{id} (full replace / create-or-update).
func (p *Pusher) putUser(ctx context.Context, cfg *models.ScimPushConfig, user *models.User) (*int, error) {
	resource := buildSCIMUser(user)
	body, err := json.Marshal(resource)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	url := fmt.Sprintf("%s/Users/%s", cfg.EndpointURL, user.ID)
	return p.doRequest(ctx, cfg.BearerToken, http.MethodPut, url, body)
}

// deactivateUser sends a SCIM PATCH /Users/{id} setting active=false.
func (p *Pusher) deactivateUser(ctx context.Context, cfg *models.ScimPushConfig, user *models.User) (*int, error) {
	patch := map[string]any{
		"schemas": []string{scimPatchOp},
		"Operations": []map[string]any{
			{"op": "replace", "path": "active", "value": false},
		},
	}
	body, err := json.Marshal(patch)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	url := fmt.Sprintf("%s/Users/%s", cfg.EndpointURL, user.ID)
	return p.doRequest(ctx, cfg.BearerToken, http.MethodPatch, url, body)
}

// putGroup sends a SCIM PUT /Groups/{id}.
func (p *Pusher) putGroup(ctx context.Context, cfg *models.ScimPushConfig, group *models.Group, memberIDs []uuid.UUID) (*int, error) {
	resource := buildSCIMGroup(group, memberIDs)
	body, err := json.Marshal(resource)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	url := fmt.Sprintf("%s/Groups/%s", cfg.EndpointURL, group.ID)
	return p.doRequest(ctx, cfg.BearerToken, http.MethodPut, url, body)
}

// deleteGroup sends a SCIM DELETE /Groups/{id}.
func (p *Pusher) deleteGroup(ctx context.Context, cfg *models.ScimPushConfig, group *models.Group) (*int, error) {
	url := fmt.Sprintf("%s/Groups/%s", cfg.EndpointURL, group.ID)
	return p.doRequest(ctx, cfg.BearerToken, http.MethodDelete, url, nil)
}

// doRequest executes an HTTP request and returns (httpStatus, error).
// httpStatus is nil on network-level errors (no response received).
func (p *Pusher) doRequest(ctx context.Context, bearerToken, method, url string, body []byte) (*int, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck
	status := resp.StatusCode
	if status < 200 || status >= 300 {
		return &status, fmt.Errorf("SCIM %s returned %d", method, status)
	}
	return &status, nil
}

// ── SCIM 2.0 User resource ────────────────────────────────────────────────────

type scimUser struct {
	Schemas    []string    `json:"schemas"`
	ID         string      `json:"id"`
	ExternalID string      `json:"externalId"`
	UserName   string      `json:"userName"`
	Active     bool        `json:"active"`
	Name       *scimName   `json:"name,omitempty"`
	Emails     []scimEmail `json:"emails"`
}

type scimName struct {
	Formatted  string `json:"formatted"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Primary bool   `json:"primary"`
}

func buildSCIMUser(u *models.User) scimUser {
	su := scimUser{
		Schemas:    []string{scimSchema},
		ID:         u.ID.String(),
		ExternalID: u.ID.String(),
		UserName:   u.Email,
		Active:     u.IsActive,
		Emails: []scimEmail{
			{Value: u.Email, Type: "work", Primary: true},
		},
	}

	var firstName, lastName string
	if u.FirstName != nil {
		firstName = *u.FirstName
	}
	if u.LastName != nil {
		lastName = *u.LastName
	}
	if firstName != "" || lastName != "" {
		su.Name = &scimName{
			Formatted:  firstName + " " + lastName,
			GivenName:  firstName,
			FamilyName: lastName,
		}
	}

	return su
}

// ── SCIM 2.0 Group resource ───────────────────────────────────────────────────

type scimGroup struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id"`
	ExternalID  string       `json:"externalId"`
	DisplayName string       `json:"displayName"`
	Members     []scimMember `json:"members"`
}

type scimMember struct {
	Value string `json:"value"`
	Type  string `json:"type,omitempty"`
}

func buildSCIMGroup(g *models.Group, memberIDs []uuid.UUID) scimGroup {
	members := make([]scimMember, 0, len(memberIDs))
	for _, id := range memberIDs {
		members = append(members, scimMember{Value: id.String(), Type: "User"})
	}
	return scimGroup{
		Schemas:     []string{scimGroupSchema},
		ID:          g.ID.String(),
		ExternalID:  g.ID.String(),
		DisplayName: g.Name,
		Members:     members,
	}
}
