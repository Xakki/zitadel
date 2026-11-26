package yandex

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

// The errors of FetchUser end up in logs, events and the failure redirect of the intent.
// Errors of requests to Yandex are therefore never passed on, as they may contain
// response bodies and with them tokens, credentials or user data.

var (
	errRequestTimeout  = errors.New("request timed out")
	errRequestFailed   = errors.New("request failed")
	errInvalidResponse = errors.New("invalid response")
)

// knownErrorCodes are the only values of a response which may be part of an error.
var knownErrorCodes = []string{
	"access_denied",
	"authorization_pending",
	"bad_verification_code",
	"invalid_client",
	"invalid_grant",
	"invalid_request",
	"invalid_scope",
	"invalid_token",
	"server_error",
	"slow_down",
	"temporarily_unavailable",
	"unauthorized_client",
	"unsupported_grant_type",
}

// httpStatusRegexp extracts the status code from the error of [httphelper.HttpRequest],
// which is only available as text and followed by the response body.
var httpStatusRegexp = regexp.MustCompile(`^http status not ok: ([1-5][0-9]{2}) `)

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
	msg := "unsuccessful response"
	if e.status != 0 {
		msg += fmt.Sprintf(", status %d", e.status)
	}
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
	var oidcErr *oidc.Error
	if errors.As(err, &oidcErr) {
		return newResponseError(0, string(oidcErr.ErrorType))
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return errRequestTimeout
		}
		return errRequestFailed
	}
	if matches := httpStatusRegexp.FindStringSubmatch(err.Error()); matches != nil {
		status, _ := strconv.Atoi(matches[1])
		return newResponseError(status, "")
	}
	return errInvalidResponse
}
