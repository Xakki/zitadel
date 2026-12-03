package vkid

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"

	httpclient "github.com/zitadel/zitadel/internal/api/http"
)

const (
	maxAvatarBytes       = 1 << 19
	maxAvatarDimension   = 1024
	avatarRequestTimeout = 3 * time.Second
)

var (
	// Never propagate URL-bearing parser or transport errors to the login path.
	errAvatarNotAllowed = errors.New("VK avatar source not allowed")
	errAvatarDownload   = errors.New("VK avatar download failed")
	errAvatarImage      = errors.New("unsupported VK avatar image")
	avatarDNSHostname   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	avatarIPv6Unicast   = netip.MustParsePrefix("2000::/3")
	avatarSpecialIPs    = [...]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

// AvatarDownloader fetches images for URLs obtained from a verified VK ID intent.
type AvatarDownloader struct {
	client *http.Client
}

func NewAvatarDownloader() *AvatarDownloader {
	dialer := &net.Dialer{Control: checkAvatarDial}
	transport := &http.Transport{
		DialContext:            dialer.DialContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &AvatarDownloader{
		client: &http.Client{
			Timeout:       avatarRequestTimeout,
			Transport:     &httpclient.MaxBytesRoundTripper{Underlying: transport, MaxBytes: maxAvatarBytes},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func checkAvatarDial(_ string, address string, _ syscall.RawConn) error {
	// The dialer calls Control with the resolved IP, not the original hostname.
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return errAvatarNotAllowed
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return errAvatarNotAllowed
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !avatarIPv6Unicast.Contains(ip)) {
		return errAvatarNotAllowed
	}
	for _, prefix := range avatarSpecialIPs {
		if prefix.Contains(ip) {
			return errAvatarNotAllowed
		}
	}
	return nil
}

// Fetch returns a bounded, re-encoded image suitable for local avatar storage.
func (d *AvatarDownloader) Fetch(ctx context.Context, rawURL string) (data []byte, contentType string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Fragment != "" {
		return nil, "", errAvatarNotAllowed
	}
	host, authority := strings.ToLower(req.URL.Hostname()), strings.ToLower(req.URL.Host)
	if len(host) > 253 || !avatarDNSHostname.MatchString(host) || net.ParseIP(host) != nil ||
		(authority != host && authority != host+":443") {
		return nil, "", errAvatarNotAllowed
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, "", errAvatarDownload
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", errAvatarDownload
	}
	input, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", errAvatarDownload
	}
	return encodeAvatar(input)
}

func encodeAvatar(input []byte) ([]byte, string, error) {
	var (
		decodeConfig func(io.Reader) (image.Config, error)
		decode       func(io.Reader) (image.Image, error)
		encode       func(io.Writer, image.Image) error
		contentType  string
	)
	switch http.DetectContentType(input) {
	case "image/jpeg":
		decodeConfig, decode = jpeg.DecodeConfig, jpeg.Decode
		encode = func(w io.Writer, img image.Image) error { return jpeg.Encode(w, img, nil) }
		contentType = "image/jpeg"
	case "image/png":
		decodeConfig, decode, encode = png.DecodeConfig, png.Decode, png.Encode
		contentType = "image/png"
	default:
		return nil, "", errAvatarImage
	}
	cfg, err := decodeConfig(bytes.NewReader(input))
	if err != nil || cfg.Width < 1 || cfg.Width > maxAvatarDimension || cfg.Height < 1 || cfg.Height > maxAvatarDimension {
		return nil, "", errAvatarImage
	}
	decoded, err := decode(bytes.NewReader(input))
	if err != nil || decoded.Bounds().Dx() != cfg.Width || decoded.Bounds().Dy() != cfg.Height {
		return nil, "", errAvatarImage
	}
	var output avatarBuffer
	if err := encode(&output, decoded); err != nil {
		return nil, "", errAvatarImage
	}
	return output.buf.Bytes(), contentType, nil
}

type avatarBuffer struct{ buf bytes.Buffer }

func (b *avatarBuffer) Write(data []byte) (int, error) {
	if len(data) > maxAvatarBytes-b.buf.Len() {
		return 0, errAvatarImage
	}
	return b.buf.Write(data)
}
