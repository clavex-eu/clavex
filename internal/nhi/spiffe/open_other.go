//go:build !unix

package spiffe

import "os"

func openPolicy(string) (*os.File, error) { return nil, ErrUnavailable }
