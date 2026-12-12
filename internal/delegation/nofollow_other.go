//go:build !unix

package delegation

import "os"

// Fail closed where descriptor-relative, no-follow opening is not implemented.
func openNoFollow(string, int, uint32) (*os.File, error) { return nil, ErrDenied }
func createAt(*os.File, string) (*os.File, error)        { return nil, ErrDenied }
