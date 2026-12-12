package testsupport

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEvidenceRequiresPrivateRootAndRealContainment(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	t.Setenv("CLAVEX_TEST_EVIDENCE_ROOT", root)
	child := filepath.Join(root, "receipt")
	require.NoError(t, os.Mkdir(child, 0700))
	require.True(t, ProtectedEvidenceDirectory(child))
	outside := t.TempDir()
	require.False(t, ProtectedEvidenceDirectory(outside))
	escape := filepath.Join(root, "escape")
	require.NoError(t, os.Symlink(outside, escape))
	require.False(t, ProtectedEvidenceDirectory(escape))
	require.NoError(t, os.Chmod(root, 0755))
	require.False(t, ProtectedEvidenceDirectory(child))
	require.NoError(t, os.Chmod(root, 0700))
}
