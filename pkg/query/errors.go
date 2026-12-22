// Package query owns authorized projection, filtering, aggregation and
// revision checks over immutable published snapshots.
package query

import (
	"fmt"
	"net/http"
)

// Error is a stable, sanitized public API error.
type Error struct {
	Status     int
	Code       string
	Message    string
	RetryAfter int
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

func newError(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

func ErrInvalidRequest(message string) *Error {
	return newError(http.StatusBadRequest, "invalid_request", message)
}
func ErrInvalidFilter(message string) *Error {
	return newError(http.StatusBadRequest, "invalid_filter", message)
}
func ErrForbidden() *Error {
	return newError(http.StatusForbidden, "forbidden", "You do not have access to this resource.")
}
func ErrNotFound() *Error {
	return newError(http.StatusNotFound, "not_found", "The requested resource was not found.")
}
func ErrRevisionChanged() *Error {
	return newError(http.StatusConflict, "revision_changed", "Results changed. Reload the summary and restart at page one.")
}
func ErrInitializing() *Error {
	return &Error{Status: http.StatusServiceUnavailable, Code: "initializing", Message: "The initial synchronization is still in progress.", RetryAfter: 2}
}
func ErrSyncUnavailable() *Error {
	return &Error{Status: http.StatusServiceUnavailable, Code: "sync_unavailable", Message: "Security data is temporarily unavailable.", RetryAfter: 5}
}
func ErrSourceAccessDenied() *Error {
	return newError(http.StatusServiceUnavailable, "source_access_denied", "Access to the required security data source was denied.")
}
func ErrQueryTimeout() *Error {
	return newError(http.StatusGatewayTimeout, "query_timeout", "The query exceeded its time budget.")
}
func ErrResponseTooLarge() *Error {
	return newError(http.StatusUnprocessableEntity, "response_too_large", "The response is too large. Reduce the page size or narrow the request.")
}
func ErrRateLimited(retry int) *Error {
	if retry < 1 {
		retry = 1
	}
	return &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many requests. Retry later.", RetryAfter: retry}
}
