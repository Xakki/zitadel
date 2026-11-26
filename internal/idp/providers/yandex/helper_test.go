package yandex

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const originalURLHeader = "X-Test-Original-Url"

type response struct {
	status      int
	contentType string
	body        string
}

func jsonResponse(status int, body string) response {
	return response{status: status, contentType: "application/json", body: body}
}

type recordedRequest struct {
	method      string
	originalURL string
	header      http.Header
	body        string
}

// fakeYandex is an httptest server standing in for the Yandex endpoints.
type fakeYandex struct {
	token    response
	userInfo response

	mu       sync.Mutex
	requests []recordedRequest
}

func (f *fakeYandex) recorded() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests...)
}

// client starts the server and returns a client sending every request to it,
// so no request can reach a real endpoint.
func (f *fakeYandex) client(t *testing.T) *http.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, recordedRequest{
			method:      r.Method,
			originalURL: r.Header.Get(originalURLHeader),
			header:      r.Header.Clone(),
			body:        string(body),
		})
		f.mu.Unlock()

		var resp response
		switch r.URL.Path {
		case "/token":
			resp = f.token
		case "/info":
			resp = f.userInfo
		default:
			resp = response{status: http.StatusNotFound}
		}
		w.Header().Set("Content-Type", resp.contentType)
		w.WriteHeader(resp.status)
		_, _ = io.WriteString(w, resp.body)
	}))
	t.Cleanup(server.Close)

	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set(originalURLHeader, r.URL.String())
		clone.URL.Scheme = target.Scheme
		clone.URL.Host = target.Host
		clone.Host = target.Host
		return http.DefaultTransport.RoundTrip(clone)
	})}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type syncBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// captureLogs records the output of the default loggers.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buffer := new(syncBuffer)
	logger, writer, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(logger)
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	return buffer
}

// assertNoSecrets checks the error and its whole chain.
func assertNoSecrets(t *testing.T, err error, secrets []string) {
	t.Helper()
	for current := err; current != nil; current = errors.Unwrap(current) {
		for _, text := range []string{current.Error(), fmt.Sprintf("%v", current), fmt.Sprintf("%+v", current), fmt.Sprintf("%#v", current)} {
			for _, secret := range secrets {
				assert.NotContains(t, text, secret)
			}
		}
	}
	var retrieveErr *oauth2.RetrieveError
	assert.False(t, errors.As(err, &retrieveErr), "the response of the token endpoint must not be reachable")
	var urlErr *url.Error
	assert.False(t, errors.As(err, &urlErr), "the transport error must not be reachable")
}
