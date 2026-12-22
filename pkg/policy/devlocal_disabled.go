//go:build !devlocal

package policy

// DevLocalAllowed reports whether the explicit development-only connection
// mode is compiled into this build.
func DevLocalAllowed() bool { return false }
