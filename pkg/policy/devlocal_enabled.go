//go:build devlocal

package policy

// DevLocalAllowed is enabled only in isolated development builds.
func DevLocalAllowed() bool { return true }
