// Package testsupport contains portable acceptance-fixture safeguards. It never
// creates laboratories or evidence directories and is not runtime authority.
package testsupport

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/clavex-eu/clavex/internal/distribution"
)

// ProtectedEvidenceDirectory requires an existing owner-private root and real
// containment after symlink resolution. Public fixtures require an explicit root.
func ProtectedEvidenceDirectory(directory string) bool {
	root := distribution.TestEvidenceRoot()
	if root == "" || !filepath.IsAbs(root) {
		return false
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	info, err := os.Stat(resolvedRoot)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return false
	}
	target, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return false
	}
	info, err = os.Stat(target)
	if err != nil || !info.IsDir() {
		return false
	}
	relative, err := filepath.Rel(resolvedRoot, target)
	return err == nil && !filepath.IsAbs(relative) && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
