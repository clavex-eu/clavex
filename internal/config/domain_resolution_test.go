package config

import (
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDomainResolutionBudget(t *testing.T) {
	t.Setenv("CLAVEX_DEV", "true")
	file := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(file, []byte("dev: true\n"), 0600))
	for _, c := range []struct {
		value string
		valid bool
	}{{"500ms", true}, {"100ms", true}, {"0s", false}, {"-1s", false}, {"31s", false}, {"invalid", false}} {
		t.Run(c.value, func(t *testing.T) {
			t.Setenv("CLAVEX_HTTP_CUSTOM_DOMAIN_RESOLUTION_TIMEOUT", c.value)
			cfg, err := LoadFrom(file)
			if c.valid {
				require.NoError(t, err)
				want, _ := time.ParseDuration(c.value)
				require.Equal(t, want, cfg.HTTP.CustomDomainResolutionTimeout)
			} else {
				require.Error(t, err)
			}
		})
	}
}
