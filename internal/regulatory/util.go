package regulatory

import (
	"crypto/sha256"
	"fmt"
)

// sha256Short returns the first 16 hex characters of the SHA-256 of data.
// Used as a cheap content fingerprint for non-versioned HTTP sources.
func sha256Short(data string) string {
	h := sha256.Sum256([]byte(data))
	return fmt.Sprintf("%x", h[:8])
}
