//go:build !unix

package token

// preserveOwner is a no-op on platforms without Unix ownership semantics
// (the daemon and CLI only ship for linux; this keeps vet/build green on
// Windows/macOS dev machines).
func preserveOwner(dst, path string) error { return nil }
