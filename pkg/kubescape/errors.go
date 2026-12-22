package kubescape

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type ErrorKind string

const (
	ErrKindUnauthorized  ErrorKind = "unauthorized"
	ErrKindForbidden     ErrorKind = "forbidden"
	ErrKindNotFound      ErrorKind = "not_found"
	ErrKindGone          ErrorKind = "gone"
	ErrKindConflict      ErrorKind = "conflict"
	ErrKindTooLarge      ErrorKind = "too_large"
	ErrKindMalformed     ErrorKind = "malformed"
	ErrKindRateLimited   ErrorKind = "rate_limited"
	ErrKindTransient     ErrorKind = "transient"
	ErrKindUnsupported   ErrorKind = "unsupported"
	ErrKindInvalidConfig ErrorKind = "invalid_config"
)

// APIError is a sanitized transport error. It never carries upstream bodies.
type APIError struct {
	Kind       ErrorKind
	StatusCode int
	Code       string
	RetryAfter time.Duration
	Resource   string
}

func (e *APIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("%s (status %d)", e.Code, e.StatusCode)
	}
	return e.Code
}

func ErrorKindOf(err error) ErrorKind {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Kind
	}
	return ""
}

func IsForbidden(err error) bool {
	k := ErrorKindOf(err)
	return k == ErrKindForbidden || k == ErrKindUnauthorized
}

func IsNotFound(err error) bool { return ErrorKindOf(err) == ErrKindNotFound }
func IsGone(err error) bool     { return ErrorKindOf(err) == ErrKindGone }
func IsConflict(err error) bool { return ErrorKindOf(err) == ErrKindConflict }
func IsTooLarge(err error) bool { return ErrorKindOf(err) == ErrKindTooLarge }
func IsTransient(err error) bool {
	k := ErrorKindOf(err)
	return k == ErrKindTransient || k == ErrKindRateLimited
}

func classError(status int, header http.Header, resource string) *APIError {
	e := &APIError{StatusCode: status, Resource: resource}
	switch status {
	case http.StatusUnauthorized:
		e.Kind, e.Code = ErrKindUnauthorized, "source_unauthorized"
	case http.StatusForbidden:
		e.Kind, e.Code = ErrKindForbidden, "source_forbidden"
	case http.StatusNotFound:
		e.Kind, e.Code = ErrKindNotFound, "source_not_found"
	case http.StatusGone:
		e.Kind, e.Code = ErrKindGone, "source_continuation_expired"
	case http.StatusConflict:
		e.Kind, e.Code = ErrKindConflict, "source_conflict"
	case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		e.Kind, e.Code = ErrKindTooLarge, "response_too_large"
	case http.StatusTooManyRequests:
		e.Kind, e.Code = ErrKindRateLimited, "source_rate_limited"
	default:
		if status >= 500 {
			e.Kind, e.Code = ErrKindTransient, "source_unavailable"
		} else {
			e.Kind, e.Code = ErrKindMalformed, "source_request_rejected"
		}
	}
	if header != nil {
		if ra := strings.TrimSpace(header.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				d := time.Duration(secs) * time.Second
				if d > 5*time.Minute {
					d = 5 * time.Minute
				}
				e.RetryAfter = d
			} else if t, err := http.ParseTime(ra); err == nil {
				d := time.Until(t)
				if d < 0 {
					d = 0
				}
				if d > 5*time.Minute {
					d = 5 * time.Minute
				}
				e.RetryAfter = d
			}
		}
	}
	return e
}
