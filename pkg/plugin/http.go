package plugin

import "net/http"

func httpNewServeMux(handler http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	// Every path is sent to the v1 handler so unknown routes receive the
	// documented JSON error shape instead of a plain-text multiplexer 404.
	mux.Handle("/", handler)
	return mux
}

// Ensure http package remains referenced if build tags narrow helpers.
var _ = http.MethodGet
