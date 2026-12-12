package handler

import (
	"context"
	"fmt"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
)

// tenantKeySupport is embedded by consumers of the installation OIDC signing
// role. Dedicated credential, JAR and TLS keys retain their separate roles.
type tenantKeySupport struct{ tenantKeys *oidc.TenantKeyResolver }

func (s *tenantKeySupport) SetTenantKeys(keys *oidc.TenantKeyResolver) { s.tenantKeys = keys }
func (s *tenantKeySupport) signerForOrg(ctx context.Context, id uuid.UUID, legacy oidc.Signer) (oidc.Signer, error) {
	if s.tenantKeys != nil {
		return s.tenantKeys.ForOrg(ctx, id)
	}
	if legacy == nil {
		return nil, fmt.Errorf("signer unavailable")
	}
	return legacy, nil
}
func (s *tenantKeySupport) signerForSlug(ctx context.Context, slug string, legacy oidc.Signer) (oidc.Signer, error) {
	if s.tenantKeys != nil {
		return s.tenantKeys.ForSlug(ctx, slug)
	}
	if legacy == nil {
		return nil, fmt.Errorf("signer unavailable")
	}
	return legacy, nil
}
