package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Real Terraform protocol + local provider binary + real HTTP/PG/Redis. This
// test never configures an AWS/GCP/Azure provider or contacts a cloud API.
func TestDelegationTerraformAcceptance(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_TERRAFORM") != "isolated-only" {
		t.Skip("isolated Terraform CLI/provider opt-in required; SKIP is not PASS")
	}
	cli, bin := os.Getenv("TEST_TERRAFORM_BINARY"), os.Getenv("TEST_CLAVEX_PROVIDER_BINARY")
	require.NotEmpty(t, cli)
	require.NotEmpty(t, bin)
	f := newDelegationFixture(t)
	mountDelegationIntegration(f)
	dir := t.TempDir()
	rc := filepath.Join(dir, "terraform.rc")
	require.NoError(t, os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n dev_overrides {\n \"registry.terraform.io/fabio/clavex\" = %q\n }\n direct {}\n}\n", filepath.Dir(bin))), 0600))
	spec, _ := json.Marshal(f.binding.Spec)
	config := func(mfa bool) string {
		return fmt.Sprintf(`
terraform {
 required_providers {
 clavex = { source = "fabio/clavex" }
 }
}
variable "admin_a" {
 type = string
 sensitive = true
}
variable "admin_b" {
 type = string
 sensitive = true
}
provider "clavex" {
 alias = "a"
 base_url = %q
 token = var.admin_a
}
provider "clavex" {
 alias = "b"
 base_url = %q
 token = var.admin_b
}
resource "clavex_cross_org_trust" "p" {
 provider = clavex.a
 org_id = %q
 target_org_slug = %q
 allowed_client_ids = [%q]
 allowed_scopes = ["read", "write"]
 is_active = true
 require_mfa = %t
}
resource "clavex_delegation_binding" "p" {
 provider = clavex.a
 org_id = %q
 trust_id = clavex_cross_org_trust.p.id
 spec_json = %q
 revoked = false
}
resource "clavex_delegation_approval" "a" {
 provider = clavex.a
 org_id = %q
 binding_id = clavex_delegation_binding.p.id
 version = clavex_delegation_binding.p.version
}
resource "clavex_delegation_approval" "b" {
 provider = clavex.b
 org_id = %q
 binding_id = clavex_delegation_binding.p.id
 version = clavex_delegation_binding.p.version
}
`, f.server.URL, f.server.URL, f.org.ID.String(), f.other.Slug, f.b.ClientID, mfa, f.org.ID.String(), string(spec), f.org.ID.String(), f.other.ID.String())
	}
	write := func(mfa bool) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(config(mfa)), 0600))
	}
	write(false)
	command := func(ok bool, args ...string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+rc, "TF_INPUT=0", "CHECKPOINT_DISABLE=1", "TF_VAR_admin_a="+f.adminA, "TF_VAR_admin_b="+f.adminB)
		out, e := cmd.CombinedOutput()
		if ok {
			require.NoError(t, e, "Terraform %v: %s", args, out)
		} else {
			require.Error(t, e)
		}
		return out
	}
	command(true, "import", "-no-color", "clavex_cross_org_trust.p", f.org.ID.String()+"/"+f.binding.TrustID.String())
	command(true, "apply", "-auto-approve", "-no-color")
	command(true, "plan", "-detailed-exitcode", "-no-color")
	state, e := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	require.NoError(t, e)
	for _, secret := range []string{f.adminA, f.adminB, "delegation_assertion", "parent_token", "refresh_token", "client_assertion"} {
		require.NotContains(t, string(state), secret)
	}

	// Exercise schema-v0 state decoding without inferring target from old aliases.
	var historic map[string]any
	require.NoError(t, json.Unmarshal(state, &historic))
	for _, item := range historic["resources"].([]any) {
		resource := item.(map[string]any)
		if resource["type"] != "clavex_cross_org_trust" {
			continue
		}
		instance := resource["instances"].([]any)[0].(map[string]any)
		instance["schema_version"] = float64(0)
		attrs := instance["attributes"].(map[string]any)
		for k := range attrs {
			switch k {
			case "id", "org_id", "trusted_org_slug", "trusted_org_id", "allowed_scopes", "created_at":
			default:
				delete(attrs, k)
			}
		}
		attrs["trusted_org_slug"] = f.other.Slug
	}
	upgraded, _ := json.Marshal(historic)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terraform.tfstate"), upgraded, 0600))
	command(true, "apply", "-auto-approve", "-no-color")
	command(true, "plan", "-detailed-exitcode", "-no-color")
	// A credential from A must not approve the target tenant's version.
	bad := strings.Replace(config(false), `"clavex_delegation_approval" "b" {
 provider = clavex.b`, `"clavex_delegation_approval" "b" {
 provider = clavex.a`, 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(bad), 0600))
	command(true, "state", "rm", "clavex_delegation_approval.b")
	command(false, "apply", "-auto-approve", "-no-color")
	write(false)
	command(true, "apply", "-auto-approve", "-no-color")
	// Root mutation is in place: ID retained, no destroy/create or UNIQUE bypass.
	write(true)
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	var rev int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT revision FROM identity.cross_org_trusts WHERE id=$1`, f.binding.TrustID).Scan(&rev))
	require.Equal(t, 2, rev)
	var revoked bool
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT bool_and(revoked) FROM identity.delegation_bindings WHERE trust_id=$1`, f.binding.TrustID).Scan(&revoked))
	require.True(t, revoked)
	// A normal plan exposes invalidated P/approvals. A new policy version is
	// required before runtime authority can be created again.
	out := command(false, "plan", "-detailed-exitcode", "-no-color")
	require.Contains(t, string(out), "clavex_delegation_binding")

	// Omitted optional-computed fields must retain reviewed limits/state during
	// a TTL-only update, not silently become false/empty during planning.
	omitted := config(true)
	for _, line := range []string{fmt.Sprintf(" allowed_client_ids = [%q]\n", f.b.ClientID), " allowed_scopes = [\"read\", \"write\"]\n", " is_active = true\n", " require_mfa = true\n"} {
		omitted = strings.Replace(omitted, line, "", 1)
	}
	omitted = strings.Replace(omitted, " target_org_slug = ", " max_token_ttl = 120\n target_org_slug = ", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(omitted), 0600))
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	tr, e := f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, e)
	require.True(t, tr.IsActive)
	require.True(t, tr.RequireMFA)
	require.Equal(t, []string{f.b.ClientID}, tr.AllowedClientIDs)
	require.ElementsMatch(t, []string{"read", "write"}, tr.AllowedScopes)
	require.NotNil(t, tr.MaxTokenTTL)
	require.Equal(t, 120, *tr.MaxTokenTTL)
	// Omitted/null values preserve the cap; numeric zero explicitly removes it.
	for _, ttl := range []string{"", " max_token_ttl = null\n"} {
		cfg := strings.Replace(config(true), " target_org_slug = ", ttl+" target_org_slug = ", 1)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(cfg), 0600))
		command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
		current, err := f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
		require.NoError(t, err)
		require.NotNil(t, current.MaxTokenTTL)
		require.Equal(t, 120, *current.MaxTokenTTL)
	}
	// An unrelated update must not widen TTL.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(config(false)), 0600))
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	current, err := f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.NotNil(t, current.MaxTokenTTL)
	require.Equal(t, 120, *current.MaxTokenTTL)
	// Import an already capped trust and exercise state-v0 upgrade against the
	// observed server cap, rather than reconstructing it from old null state.
	command(true, "state", "rm", "clavex_cross_org_trust.p")
	command(true, "import", "-no-color", "clavex_cross_org_trust.p", f.org.ID.String()+"/"+f.binding.TrustID.String())
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	current, err = f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.NotNil(t, current.MaxTokenTTL)
	require.Equal(t, 120, *current.MaxTokenTTL)
	// State that has never observed the cap must fail closed if an operator
	// suppresses refresh; omission must still not clear the remote cap.
	safeState, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	require.NoError(t, err)
	var unobserved map[string]any
	require.NoError(t, json.Unmarshal(safeState, &unobserved))
	for _, item := range unobserved["resources"].([]any) {
		res := item.(map[string]any)
		if res["type"] == "clavex_cross_org_trust" {
			res["instances"].([]any)[0].(map[string]any)["attributes"].(map[string]any)["max_token_ttl"] = nil
		}
	}
	unsafeState, err := json.Marshal(unobserved)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terraform.tfstate"), unsafeState, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(config(true)), 0600))
	rejected := command(false, "apply", "-refresh=false", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	require.Contains(t, string(rejected), "Trust TTL must be observed")
	current, err = f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.NotNil(t, current.MaxTokenTTL)
	require.Equal(t, 120, *current.MaxTokenTTL)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terraform.tfstate"), safeState, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(config(false)), 0600))
	cappedState, err := os.ReadFile(filepath.Join(dir, "terraform.tfstate"))
	require.NoError(t, err)
	var cappedHistoric map[string]any
	require.NoError(t, json.Unmarshal(cappedState, &cappedHistoric))
	for _, item := range cappedHistoric["resources"].([]any) {
		resource := item.(map[string]any)
		if resource["type"] != "clavex_cross_org_trust" {
			continue
		}
		instance := resource["instances"].([]any)[0].(map[string]any)
		instance["schema_version"] = float64(0)
		attrs := instance["attributes"].(map[string]any)
		for k := range attrs {
			switch k {
			case "id", "org_id", "trusted_org_slug", "trusted_org_id", "allowed_scopes", "created_at":
			default:
				delete(attrs, k)
			}
		}
		attrs["trusted_org_slug"] = f.other.Slug
	}
	cappedUpgraded, _ := json.Marshal(cappedHistoric)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "terraform.tfstate"), cappedUpgraded, 0600))
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	command(true, "plan", "-detailed-exitcode", "-no-color", "-target=clavex_cross_org_trust.p")
	current, err = f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.NotNil(t, current.MaxTokenTTL)
	require.Equal(t, 120, *current.MaxTokenTTL)
	// Omitted cap adopts external drift; an explicit numeric cap reconciles it.
	_, err = f.pool.Exec(context.Background(), `UPDATE identity.cross_org_trusts SET max_token_ttl=90 WHERE id=$1`, f.binding.TrustID)
	require.NoError(t, err)
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	current, err = f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.NotNil(t, current.MaxTokenTTL)
	require.Equal(t, 90, *current.MaxTokenTTL)
	cfgNumeric := strings.Replace(config(false), " target_org_slug = ", " max_token_ttl = 120\n target_org_slug = ", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(cfgNumeric), 0600))
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	// Explicit removal must be visible before apply.
	cfg := strings.Replace(config(false), " target_org_slug = ", " max_token_ttl = 0\n target_org_slug = ", 1)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.tf"), []byte(cfg), 0600))
	plan := command(false, "plan", "-detailed-exitcode", "-no-color", "-target=clavex_cross_org_trust.p")
	require.Contains(t, string(plan), "120 -> 0")
	command(true, "apply", "-auto-approve", "-no-color", "-target=clavex_cross_org_trust.p")
	current, err = f.handler.crossOrgTrusts.GetByID(context.Background(), f.binding.TrustID, f.org.ID)
	require.NoError(t, err)
	require.Nil(t, current.MaxTokenTTL)
	command(true, "plan", "-detailed-exitcode", "-no-color", "-target=clavex_cross_org_trust.p")
	// Do not let fixture teardown retain the additional provider-managed binding.
	t.Log("Terraform import/apply/no-drift, distinct approvals, negative A-as-B, in-place trust update and invalidation passed")
}
