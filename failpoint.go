//go:build failpoint

// Test builds only: stop at a named step, as a cut power or a pulled stick would.
package main

import (
	"os"

	"certificates/internal/cert"
)

func init() { cert.StopAt(os.Getenv("MOSCERT_STOP_AT"), func() { os.Exit(99) }) }
