package domain

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeIDPIcon(t *testing.T) {
	const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M0 0h24v24H0z" fill="none"/></svg>`
	const safeRefsSVG = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><linearGradient id="g"/></defs>` +
		`<rect fill="url(#g)" style="stroke: url( '#g' )"/><use xlink:href="#g"/><image href="data:image/png;base64,iVBORw0KGgo="/>` +
		`<style>rect{fill:url(data:image/png;base64,iVBORw0KGgo=)}</style><animate attributeName="opacity" values="0;1"/></svg>`
	svgDataURI := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 16)...)
	pngDataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	jpeg := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, make([]byte, 16)...)
	gif := append([]byte("GIF89a"), make([]byte, 16)...)
	webp := append(append([]byte("RIFF\x00\x00\x00\x00WEBP"), []byte("VP8 ")...), make([]byte, 8)...)

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "empty", input: "", want: ""},
		{name: "whitespace only", input: "  \n ", want: ""},
		{name: "svg markup", input: svg, want: svgDataURI},
		{name: "svg markup with xml declaration and comment", input: `<?xml version="1.0"?><!-- logo --><svg viewBox="0 0 1 1"></svg>`, want: "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<?xml version="1.0"?><!-- logo --><svg viewBox="0 0 1 1"></svg>`))},
		{name: "svg data uri base64", input: svgDataURI, want: svgDataURI},
		{name: "svg with local references and data image", input: safeRefsSVG, want: "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(safeRefsSVG))},
		{name: "svg data uri percent encoded", input: "data:image/svg+xml;charset=utf-8,%3Csvg%20viewBox%3D%220%200%2024%2024%22%3E%3Cpath%20d%3D%22M0%200h24v24H0z%22%20fill%3D%22none%22%2F%3E%3C%2Fsvg%3E", want: "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(`<svg viewBox="0 0 24 24"><path d="M0 0h24v24H0z" fill="none"/></svg>`))},
		{name: "raw base64 svg", input: base64.StdEncoding.EncodeToString([]byte(svg)), want: svgDataURI},
		{name: "png data uri", input: pngDataURI, want: pngDataURI},
		{name: "raw base64 png without padding", input: base64.RawStdEncoding.EncodeToString(png), want: pngDataURI},
		{name: "raw base64 png with line breaks", input: strings.Join(splitEvery(base64.StdEncoding.EncodeToString(png), 8), "\n"), want: pngDataURI},
		{name: "jpeg uppercase mime with jpg alias", input: "DATA:image/jpg;base64," + base64.StdEncoding.EncodeToString(jpeg), want: "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(jpeg)},
		{name: "raw gif", input: base64.StdEncoding.EncodeToString(gif), want: "data:image/gif;base64," + base64.StdEncoding.EncodeToString(gif)},
		{name: "raw webp", input: base64.StdEncoding.EncodeToString(webp), want: "data:image/webp;base64," + base64.StdEncoding.EncodeToString(webp)},
		{name: "http url", input: "http://example.com/icon.png", wantErr: ErrIDPIconUnsupported},
		{name: "https url", input: "HTTPS://example.com/icon.png", wantErr: ErrIDPIconUnsupported},
		{name: "protocol relative url", input: "//example.com/icon.png", wantErr: ErrIDPIconUnsupported},
		{name: "javascript url", input: "javascript:alert(1)", wantErr: ErrIDPIconUnsupported},
		{name: "html data uri", input: "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", wantErr: ErrIDPIconUnsupported},
		{name: "data uri without comma", input: "data:image/png;base64", wantErr: ErrIDPIconInvalid},
		{name: "declared mime mismatch", input: "data:image/png;base64," + base64.StdEncoding.EncodeToString(gif), wantErr: ErrIDPIconUnsupported},
		{name: "non base64 png data uri", input: "data:image/png,abc", wantErr: ErrIDPIconInvalid},
		{name: "unknown magic bytes", input: base64.StdEncoding.EncodeToString([]byte("just some text")), wantErr: ErrIDPIconUnsupported},
		{name: "html markup", input: `<html><body>hi</body></html>`, wantErr: ErrIDPIconUnsupported},
		{name: "invalid base64", input: "not base64 at all!", wantErr: ErrIDPIconInvalid},
		{name: "svg with script", input: `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with prefixed script", input: `<svg xmlns:x="http://www.w3.org/2000/svg"><x:script>alert(1)</x:script></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with foreignObject", input: `<svg><foreignObject><div>hi</div></foreignObject></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with onload", input: `<svg onload="alert(1)"></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with onclick without quotes", input: `<svg><rect ONCLICK = alert(1) /></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with slash separated handler", input: `<svg/onload=alert(1)>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with javascript href", input: `<svg><a href="javascript:alert(1)"><rect/></a></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with entity", input: `<!DOCTYPE svg [<!ENTITY x "y">]><svg>&x;</svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with encoded javascript scheme", input: `<svg><a href="javascript&#58;alert(1)"><rect/></a></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with hex encoded javascript scheme in text", input: `<svg><set to="&#x6A;avascript&colon;alert(1)"/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with double encoded javascript scheme", input: `<svg><set to="javascript&amp;#58;alert(1)"/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with control characters in javascript scheme", input: "<svg><set to=\"java\tscr\x00ipt :alert(1)\"/></svg>", wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with encoded newline in javascript scheme", input: `<svg><set to="java&#10;script:alert(1)"/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg smil animating event handler", input: `<svg><rect><set attributeName="onmouseover" to="alert(1)"/></rect></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg smil animating href", input: `<svg><a><animate attributeName = 'href' values="#a;#b"/></a></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg smil animating xlink href", input: `<svg><a><set attributeName="xlink:href" to="#b"/></a></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with external image href", input: `<svg><image href="https://example.com/track.png"/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with external xlink href", input: `<svg xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href='//example.com/s.svg#i'/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with unquoted relative href", input: `<svg><image href=icon.png /></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with css url in style attribute", input: `<svg><rect style="fill: url( 'https://example.com/x' )"/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with css url in style element", input: `<svg><style>rect{background:url(http://example.com/x)}</style><rect/></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "svg with css import", input: `<svg><style>@import "x.css";</style></svg>`, wantErr: ErrIDPIconUnsafeSVG},
		{name: "base64 svg with script", input: base64.StdEncoding.EncodeToString([]byte(`<svg><script>alert(1)</script></svg>`)), wantErr: ErrIDPIconUnsafeSVG},
		{name: "too large", input: base64.StdEncoding.EncodeToString(append(png, make([]byte, IDPIconMaxSize)...)), wantErr: ErrIDPIconTooLarge},
		{name: "too large svg markup", input: `<svg>` + strings.Repeat(" ", IDPIconMaxSize) + `</svg>`, wantErr: ErrIDPIconTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeIDPIcon(tt.input)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNormalizeIDPIcon_MaxSize(t *testing.T) {
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, IDPIconMaxSize-8)...)
	got, err := NormalizeIDPIcon(base64.StdEncoding.EncodeToString(png))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(got, "data:image/png;base64,"))
	// normalizing a normalized icon is stable
	again, err := NormalizeIDPIcon(got)
	require.NoError(t, err)
	assert.Equal(t, got, again)
}

func splitEvery(s string, n int) []string {
	parts := make([]string, 0, len(s)/n+1)
	for len(s) > n {
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return append(parts, s)
}
