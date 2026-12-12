#!/bin/sh
# Existing fixtures adapted to the selected composition; fail before broad CI.
set -eu
go test -p 1 ./internal/bundidsaml ./internal/handler ./internal/repository ./internal/server ./internal/oidc \
  -race -count=1 -timeout 10m \
  -run '^TestDCR|^TestPublicSPIFFE|^TestPublicDirectionalTrustHistory|^TestPublicFederationAdminMountedOrgContract|^TestSPIFFERegistrationScopeCompatibilityProfiles|^TestSAMLRequiresTrustedIssuerMaterial$|^TestPublicPilotEmbeddedOpenAPIExcludesReservedContracts$|^TestOIDCRotationLifecycleMatchesDistribution$|^TestTenantImportedKeyAndLoadFailuresNeverUseGlobal$|^TestTenantConcurrentFirstUseKeepsGlobalInheritance$|^TestTenantResolverRefreshesInstallationKeyAcrossReplicas$|^TestOrgSigner_DefaultMatchesDistributionProfile$|^TestSPIFFEParsedRequestCompatibilityProfiles$|^TestSPIFFERequestedScopeCompatibilityProfiles$'
