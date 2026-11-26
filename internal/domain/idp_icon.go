package domain

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IDPIconMaxSize is the maximum size of a decoded identity provider icon in bytes.
const IDPIconMaxSize = 16 * 1024

const (
	idpIconMimePNG  = "image/png"
	idpIconMimeJPEG = "image/jpeg"
	idpIconMimeGIF  = "image/gif"
	idpIconMimeWebP = "image/webp"
	idpIconMimeSVG  = "image/svg+xml"
)

var (
	ErrIDPIconInvalid     = errors.New("invalid identity provider icon")
	ErrIDPIconTooLarge    = errors.New("identity provider icon too large")
	ErrIDPIconUnsupported = errors.New("unsupported identity provider icon type")
	ErrIDPIconUnsafeSVG   = errors.New("identity provider icon contains unsafe svg content")

	idpIconAllowedMimes = map[string]bool{
		idpIconMimePNG:  true,
		idpIconMimeJPEG: true,
		idpIconMimeGIF:  true,
		idpIconMimeWebP: true,
		idpIconMimeSVG:  true,
	}

	// svgUnsafeElement matches script and foreignObject elements, also with a namespace prefix.
	svgUnsafeElement = regexp.MustCompile(`(?i)<\s*/?\s*([a-z0-9_.-]+:)?(script|foreignobject)\b`)
	// svgEventAttribute matches event handler attributes like onload= or onclick =.
	svgEventAttribute = regexp.MustCompile(`(?i)[\s"'/;]on[a-z0-9_.:-]*\s*=`)
	// svgScriptURL matches javascript: (and vbscript:) URLs; it is applied after removing whitespace and control characters.
	svgScriptURL = regexp.MustCompile(`(?i)(java|vb)script:`)
	// svgAnimatedUnsafeAttribute matches SMIL animations (set, animate) of event handlers or links.
	svgAnimatedUnsafeAttribute = regexp.MustCompile(`(?i)attributename\s*=\s*["']?\s*(on|href|([a-z0-9_.-]+:)?href)`)
	// svgHrefAttribute matches href and xlink:href attributes with their value.
	svgHrefAttribute = regexp.MustCompile(`(?i)[\s"'/]((?:[a-z0-9_.-]+:)?href)\s*=\s*("[^"]*"|'[^']*'|[^\s>]*)`)
	// svgCSSURL matches CSS url() references with their target.
	svgCSSURL = regexp.MustCompile(`(?i)url\s*\(\s*("[^"]*"|'[^']*'|[^)]*)`)
	// svgCSSImport matches CSS @import rules.
	svgCSSImport = regexp.MustCompile(`(?i)@import`)
)

// NormalizeIDPIcon validates an identity provider icon and returns it as
// `data:image/(png|jpeg|gif|webp|svg+xml);base64,<data>`.
// Accepted inputs are SVG markup, a data URI or raw base64 of a PNG, JPEG, GIF, WebP or SVG image.
// An empty input returns an empty string.
//
// The SVG checks are defense in depth only and are not a complete SVG sanitizer.
// The real control is that consumers render the icon exclusively as image source (e.g. `<img src="data:...">`),
// where browsers neither execute scripts nor load external resources, and never inline the markup into a document.
func NormalizeIDPIcon(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", nil
	}
	lower := strings.ToLower(input)
	var (
		data         []byte
		declaredMime string
		err          error
	)
	switch {
	case strings.HasPrefix(lower, "http:"), strings.HasPrefix(lower, "https:"),
		strings.HasPrefix(lower, "javascript:"), strings.HasPrefix(lower, "vbscript:"),
		strings.HasPrefix(lower, "//"):
		return "", ErrIDPIconUnsupported
	case strings.HasPrefix(lower, "data:"):
		declaredMime, data, err = decodeIconDataURI(input)
		if err != nil {
			return "", err
		}
	case strings.HasPrefix(input, "<"), strings.HasPrefix(input, "\ufeff<"):
		data = []byte(input)
	default:
		data, err = decodeIconBase64(input)
		if err != nil {
			return "", err
		}
	}
	if len(data) == 0 {
		return "", ErrIDPIconInvalid
	}
	if len(data) > IDPIconMaxSize {
		return "", ErrIDPIconTooLarge
	}
	mime, err := detectIconMime(data)
	if err != nil {
		return "", err
	}
	if declaredMime != "" && declaredMime != mime {
		return "", ErrIDPIconUnsupported
	}
	if mime == idpIconMimeSVG {
		if err := checkSVGIcon(data); err != nil {
			return "", err
		}
	}
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data), nil
}

// decodeIconDataURI parses `data:<mime>[;param]*[;base64],<data>`.
func decodeIconDataURI(input string) (mime string, data []byte, err error) {
	header, payload, ok := strings.Cut(input[len("data:"):], ",")
	if !ok {
		return "", nil, ErrIDPIconInvalid
	}
	params := strings.Split(header, ";")
	mime = strings.ToLower(strings.TrimSpace(params[0]))
	if mime == "image/jpg" {
		mime = idpIconMimeJPEG
	}
	if !idpIconAllowedMimes[mime] {
		return "", nil, ErrIDPIconUnsupported
	}
	isBase64 := false
	for _, param := range params[1:] {
		if strings.EqualFold(strings.TrimSpace(param), "base64") {
			isBase64 = true
		}
	}
	if isBase64 {
		data, err = decodeIconBase64(payload)
		return mime, data, err
	}
	// only svg can reasonably be transported as (percent encoded) text
	if mime != idpIconMimeSVG {
		return "", nil, ErrIDPIconInvalid
	}
	unescaped, err := url.PathUnescape(payload)
	if err != nil {
		return "", nil, ErrIDPIconInvalid
	}
	return mime, []byte(unescaped), nil
}

// decodeIconBase64 decodes standard or url safe base64, with or without padding and whitespace.
func decodeIconBase64(input string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, input)
	// larger inputs can never decode to an allowed size
	if base64.StdEncoding.DecodedLen(len(cleaned)) > IDPIconMaxSize+3 {
		return nil, ErrIDPIconTooLarge
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err := enc.DecodeString(cleaned); err == nil {
			return data, nil
		}
	}
	return nil, ErrIDPIconInvalid
}

// detectIconMime detects the image type from the magic bytes.
func detectIconMime(data []byte) (string, error) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return idpIconMimePNG, nil
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		return idpIconMimeJPEG, nil
	case bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")):
		return idpIconMimeGIF, nil
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return idpIconMimeWebP, nil
	case isSVG(data):
		return idpIconMimeSVG, nil
	}
	return "", ErrIDPIconUnsupported
}

// isSVG reports whether the data is UTF-8 markup with an svg root element.
func isSVG(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	if !strings.HasPrefix(text, "<") {
		return false
	}
	lower := strings.ToLower(text)
	// the root element must be svg, only the xml declaration, comments and a doctype may precede it
	for {
		lower = strings.TrimSpace(lower)
		switch {
		case strings.HasPrefix(lower, "<?xml"):
			end := strings.Index(lower, "?>")
			if end < 0 {
				return false
			}
			lower = lower[end+2:]
		case strings.HasPrefix(lower, "<!--"):
			end := strings.Index(lower, "-->")
			if end < 0 {
				return false
			}
			lower = lower[end+3:]
		case strings.HasPrefix(lower, "<!doctype"):
			end := strings.Index(lower, ">")
			// a doctype with an internal subset ends with `]>`
			if subset := strings.Index(lower, "["); subset >= 0 && (end < 0 || subset < end) {
				end = strings.Index(lower, "]>")
				if end >= 0 {
					end++
				}
			}
			if end < 0 {
				return false
			}
			lower = lower[end+1:]
		default:
			return strings.HasPrefix(lower, "<svg") && len(lower) > 4 && strings.ContainsAny(lower[4:5], " \t\r\n>/")
		}
	}
}

// checkSVGIcon rejects svg markup which could execute code, link to or load external content.
// Character references are decoded first, so encoded variants like `javascript&#58;` are detected as well.
// See [NormalizeIDPIcon] for the actual security boundary.
func checkSVGIcon(data []byte) error {
	raw := string(data)
	// entity declarations could be used to hide content from the checks below
	if strings.Contains(strings.ToLower(raw), "<!entity") {
		return ErrIDPIconUnsafeSVG
	}
	text := decodeCharacterReferences(raw)
	if svgUnsafeElement.MatchString(text) ||
		svgEventAttribute.MatchString(text) ||
		svgAnimatedUnsafeAttribute.MatchString(text) ||
		svgCSSImport.MatchString(text) ||
		svgScriptURL.MatchString(stripURLNoise(text)) {
		return ErrIDPIconUnsafeSVG
	}
	for _, match := range svgHrefAttribute.FindAllStringSubmatch(text, -1) {
		if !isLocalOrDataImageReference(match[2], false) {
			return ErrIDPIconUnsafeSVG
		}
	}
	for _, match := range svgCSSURL.FindAllStringSubmatch(text, -1) {
		if !isLocalOrDataImageReference(match[1], true) {
			return ErrIDPIconUnsafeSVG
		}
	}
	return nil
}

// decodeCharacterReferences decodes numeric and named character references,
// repeatedly to also catch double encoded references like `&amp;#58;`.
func decodeCharacterReferences(text string) string {
	for range 3 {
		decoded := html.UnescapeString(text)
		if decoded == text {
			break
		}
		text = decoded
	}
	return text
}

// stripURLNoise removes whitespace and control characters which browsers ignore inside URL schemes.
func stripURLNoise(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\u200b' || r == '\ufeff' {
			return -1
		}
		return r
	}, text)
}

// isLocalOrDataImageReference reports whether a (quoted) reference points to a fragment of the document
// or an embedded image. For CSS, `data:` references are allowed in general.
func isLocalOrDataImageReference(value string, css bool) bool {
	value = strings.Trim(value, `"'`)
	value = strings.ToLower(stripURLNoise(value))
	if strings.HasPrefix(value, "#") {
		return true
	}
	if css {
		return strings.HasPrefix(value, "data:")
	}
	return strings.HasPrefix(value, "data:image/")
}
