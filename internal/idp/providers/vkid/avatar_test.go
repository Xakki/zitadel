package vkid

import (
	"bytes"
	"context"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	httpclient "github.com/zitadel/zitadel/internal/api/http"
)

const avatarTestHost = "cdn.vk.test"

func TestAvatarAcceptsDifferentHTTPSHosts(t *testing.T) {
	fixture := avatarTestImage(t, 3, 5, png.Encode)
	for _, rawURL := range []string{"https://photos.example.test/fixture", "https://images.example.net:443/fixture"} {
		t.Run(rawURL, func(t *testing.T) {
			downloader := NewAvatarDownloader()
			calls := 0
			setAvatarTestTransport(downloader, func(req *http.Request) (*http.Response, error) {
				calls++
				require.Equal(t, rawURL, req.URL.String())
				require.Empty(t, req.Header)
				return &http.Response{StatusCode: http.StatusOK, ContentLength: -1,
					Body: io.NopCloser(strings.NewReader(fixture)), Request: req}, nil
			})
			data, contentType, err := downloader.Fetch(t.Context(), rawURL)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, "image/png", contentType)
			require.NotEmpty(t, data)
		})
	}
}

func TestAvatarAdmission(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"missing", ""},
		{"insecure", "http://cdn.vk.test/image"},
		{"other port", "https://cdn.vk.test:8443/image"},
		{"credentials", "https://test:secret@cdn.vk.test/image"},
		{"fragment", "https://cdn.vk.test/image#fragment"},
		{"invalid DNS name", "https://*.vk.test/image"},
		{"ip literal", "https://8.8.8.8/image"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			downloader := NewAvatarDownloader()
			setAvatarTestTransport(downloader, func(req *http.Request) (*http.Response, error) {
				t.Fatal("transport called before admission")
				return nil, nil
			})
			_, _, err := downloader.Fetch(t.Context(), tc.url)
			require.ErrorIs(t, err, errAvatarNotAllowed)
		})
	}
}

func TestAvatarDirectDial(t *testing.T) {
	downloader := NewAvatarDownloader()
	transport := downloader.client.Transport.(*httpclient.MaxBytesRoundTripper).Underlying.(*http.Transport)
	require.Nil(t, transport.Proxy)
	// Use the actual production dialer; denied endpoints cannot reach connect.
	for _, address := range []string{"127.0.0.1:443", "10.0.0.1:443", "169.254.169.254:443", "100.64.0.1:443", "[::1]:443", "[::ffff:192.168.1.1]:443", "[fc00::1]:443", "[fe80::1]:443"} {
		t.Run(address, func(t *testing.T) {
			_, err := transport.DialContext(t.Context(), "tcp", address)
			require.ErrorIs(t, err, errAvatarNotAllowed)
		})
	}
}

func TestAvatarFetch(t *testing.T) {
	imagePNG := avatarTestImage(t, 3, 5, png.Encode)
	imageJPEG := avatarTestImage(t, 3, 5, func(w io.Writer, img image.Image) error { return jpeg.Encode(w, img, nil) })
	oversizeImage := avatarTestImage(t, maxAvatarDimension+1, 1, png.Encode)
	const trailer = "synthetic trailing data"
	tests := []struct {
		name        string
		status      int
		body        string
		contentType string
		wantErr     error
	}{
		{"png", 200, imagePNG + trailer, "image/png", nil},
		{"jpeg", 200, imageJPEG + trailer, "image/jpeg", nil},
		{"no redirect", 302, imagePNG, "", errAvatarDownload},
		{"unavailable", 404, imagePNG, "", errAvatarDownload},
		{"over byte limit", 200, strings.Repeat("a", maxAvatarBytes+1), "", errAvatarDownload},
		{"over dimension limit", 200, oversizeImage, "", errAvatarImage},
		{"truncated image", 200, imagePNG[:len(imagePNG)/2], "", errAvatarImage},
		{"unsupported", 200, "<html>not an avatar</html>", "", errAvatarImage},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			downloader := NewAvatarDownloader()
			calls := 0
			setAvatarTestTransport(downloader, func(req *http.Request) (*http.Response, error) {
				calls++
				require.Equal(t, avatarTestHost, req.URL.Hostname())
				require.Equal(t, http.MethodGet, req.Method)
				require.Empty(t, req.Header)
				return &http.Response{StatusCode: tc.status, ContentLength: -1,
					Header: http.Header{"Location": []string{"https://cdn.vk.test/redirect"}},
					Body:   io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
			})
			data, contentType, err := downloader.Fetch(context.Background(), "https://cdn.vk.test:443/fixture")
			require.Equal(t, 1, calls)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Empty(t, data)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.contentType, contentType)
			require.NotContains(t, string(data), trailer)
			decoded, _, err := image.Decode(bytes.NewReader(data))
			require.NoError(t, err)
			require.Equal(t, image.Rect(0, 0, 3, 5), decoded.Bounds())
		})
	}
}

func avatarTestImage(t *testing.T, width, height int, encode func(io.Writer, image.Image) error) string {
	t.Helper()
	var output bytes.Buffer
	require.NoError(t, encode(&output, image.NewRGBA(image.Rect(0, 0, width, height))))
	return output.String()
}

type avatarTestTransport func(*http.Request) (*http.Response, error)

func (fn avatarTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func setAvatarTestTransport(downloader *AvatarDownloader, fn avatarTestTransport) {
	downloader.client.Transport.(*httpclient.MaxBytesRoundTripper).Underlying = fn
}
