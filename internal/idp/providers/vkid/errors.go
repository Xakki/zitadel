package vkid

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"

	"golang.org/x/oauth2"
)

// The errors of FetchUser end up in logs, events and the failure redirect of the intent.
// Errors of requests to VK ID are therefore never passed on, as they may contain
// response bodies and with them tokens, credentials or user data.

var (
	errRequestTimeout  = errors.New("request timed out")
	errRequestFailed   = errors.New("request failed")
	errInvalidResponse = errors.New("invalid response")
	errUserIDMissing   = errors.New("user without id")
)

// knownErrorCodes are the only values of a response which may be part of an error.
var knownErrorCodes = []string{
	"access_denied",
	"interaction_required",
	"invalid_client",
	"invalid_grant",
	"invalid_id_token",
	"invalid_request",
	"invalid_scope",
	"invalid_token",
	"login_required",
	"server_error",
	"slow_down",
	"temporarily_unavailable",
	"unauthorized_client",
	"unsupported_grant_type",
}

// responseError describes an unsuccessful response.
// It only holds the status code and an error code out of [knownErrorCodes].
type responseError struct {
	status int
	code   string
}

func newResponseError(status int, code string) *responseError {
	if !slices.Contains(knownErrorCodes, code) {
		code = ""
	}
	return &responseError{status: status, code: code}
}

func (e *responseError) Error() string {
	msg := fmt.Sprintf("unsuccessful response, status %d", e.status)
	if e.code != "" {
		msg += ", error " + e.code
	}
	return msg
}

// sanitizedCause returns an error describing err without any content received or sent.
func sanitizedCause(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var retrieveErr *oauth2.RetrieveError
	if errors.As(err, &retrieveErr) {
		var status int
		if retrieveErr.Response != nil {
			status = retrieveErr.Response.StatusCode
		}
		return newResponseError(status, retrieveErr.ErrorCode)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return errRequestTimeout
		}
		return errRequestFailed
	}
	return errInvalidResponse
}
