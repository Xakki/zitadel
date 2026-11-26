package longstate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/zerrors"
)

// vkStateRegexp is the state format required by VK ID.
var vkStateRegexp = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,}$`)

// T-LS-1
func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{name: "intent id", id: "297346512345678901"},
		{name: "auth request id", id: "V2_297346512345678901"},
		{name: "single character", id: "1"},
		{name: "max length", id: strings.Repeat("a", 64)},
		{name: "empty", id: "", wantErr: true},
		{name: "too long", id: strings.Repeat("a", 65), wantErr: true},
		{name: "contains separator", id: "abc-def", wantErr: true},
		{name: "contains space", id: "abc def", wantErr: true},
		{name: "contains newline", id: "abc\n", wantErr: true},
		{name: "non ascii", id: "идентификатор", wantErr: true},
		{name: "query characters", id: "a&b=c", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, hash, err := New(tt.id)
			if tt.wantErr {
				require.Error(t, err)
				assert.True(t, zerrors.IsErrorInvalidArgument(err))
				assert.Contains(t, err.Error(), "ID=EXTIDP-")
				assert.Empty(t, state)
				assert.Empty(t, hash)
				return
			}
			require.NoError(t, err)

			assert.Len(t, state, len(tt.id)+33)
			assert.Regexp(t, vkStateRegexp, state, "must satisfy the VK ID requirements")
			assert.Regexp(t, "^"+tt.id+"-[0-9a-f]{32}$", state)

			sum := sha256.Sum256([]byte(state))
			assert.Equal(t, hex.EncodeToString(sum[:]), hash)

			id, long := Split(state)
			assert.True(t, long)
			assert.Equal(t, tt.id, id)
			assert.True(t, Verify(state, hash))
		})
	}
}

// T-LS-2: the nonce is taken from crypto/rand and differs on every call.
func TestNew_RandomNonce(t *testing.T) {
	t.Run("nonce is read from crypto/rand", func(t *testing.T) {
		// not parallel: replaces the global reader of crypto/rand
		original := rand.Reader
		t.Cleanup(func() { rand.Reader = original })

		source := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
		rand.Reader = bytes.NewReader(source)

		state, _, err := New("123")
		require.NoError(t, err)
		assert.Equal(t, "123-"+hex.EncodeToString(source), state)
	})

	t.Run("unique", func(t *testing.T) {
		const count = 1000
		states := make(map[string]struct{}, count)
		hashes := make(map[string]struct{}, count)
		for range count {
			state, hash, err := New("123")
			require.NoError(t, err)
			states[state] = struct{}{}
			hashes[hash] = struct{}{}
		}
		assert.Len(t, states, count)
		assert.Len(t, hashes, count)
	})
}

// T-LS-3: states of other providers are returned unchanged.
func TestSplit(t *testing.T) {
	nonce := strings.Repeat("0123456789abcdef", 2)
	tests := []struct {
		name     string
		state    string
		wantID   string
		wantLong bool
	}{
		{name: "long intent state", state: "297346512345678901-" + nonce, wantID: "297346512345678901", wantLong: true},
		{name: "long auth request state", state: "V2_2973-" + nonce, wantID: "V2_2973", wantLong: true},
		{name: "intent id", state: "297346512345678901", wantID: "297346512345678901"},
		{name: "auth request id", state: "V2_297346512345678901", wantID: "V2_297346512345678901"},
		{name: "empty", state: "", wantID: ""},
		{name: "uuid", state: "0b6f4f0e-5a1d-4a43-9d31-0f5c2b1e9a77", wantID: "0b6f4f0e-5a1d-4a43-9d31-0f5c2b1e9a77"},
		{name: "nonce only", state: nonce, wantID: nonce},
		{name: "empty id", state: "-" + nonce, wantID: "-" + nonce},
		{name: "too long id", state: strings.Repeat("a", 65) + "-" + nonce, wantID: strings.Repeat("a", 65) + "-" + nonce},
		{name: "short nonce", state: "123-" + nonce[1:], wantID: "123-" + nonce[1:]},
		{name: "long nonce", state: "123-" + nonce + "0", wantID: "123-" + nonce + "0"},
		{name: "uppercase nonce", state: "123-" + strings.ToUpper(nonce), wantID: "123-" + strings.ToUpper(nonce)},
		{name: "non hex nonce", state: "123-" + nonce[1:] + "g", wantID: "123-" + nonce[1:] + "g"},
		{name: "two separators", state: "123-456-" + nonce, wantID: "123-456-" + nonce},
		{name: "trailing newline", state: "123-" + nonce + "\n", wantID: "123-" + nonce + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, long := Split(tt.state)
			assert.Equal(t, tt.wantID, id)
			assert.Equal(t, tt.wantLong, long)
		})
	}
}

// T-LS-4
func TestVerify(t *testing.T) {
	state, hash, err := New("123")
	require.NoError(t, err)
	_, otherHash, err := New("123")
	require.NoError(t, err)

	replaceLast := func(s string) string {
		if strings.HasSuffix(s, "0") {
			return s[:len(s)-1] + "1"
		}
		return s[:len(s)-1] + "0"
	}
	emptySum := sha256.Sum256(nil)

	tests := []struct {
		name   string
		state  string
		stored any
		want   bool
	}{
		{name: "match", state: state, stored: hash, want: true},
		{name: "other state", state: state, stored: otherHash},
		{name: "modified state", state: replaceLast(state), stored: hash},
		{name: "only id part", state: "123", stored: hash},
		{name: "modified hash", state: state, stored: replaceLast(hash)},
		{name: "truncated hash", state: state, stored: hash[:len(hash)-1]},
		{name: "extended hash", state: state, stored: hash + "0"},
		{name: "uppercase hash", state: state, stored: strings.ToUpper(hash)},
		{name: "plain state stored instead of hash", state: state, stored: state},
		{name: "empty state", state: "", stored: hash},
		{name: "empty state with hash of empty string", state: "", stored: hex.EncodeToString(emptySum[:])},
		{name: "empty hash", state: state, stored: ""},
		{name: "missing hash", state: state, stored: nil},
		{name: "hash of wrong type", state: state, stored: []byte(hash)},
		{name: "number as hash", state: state, stored: float64(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, Verify(tt.state, tt.stored))
		})
	}
}

// Constant time behaviour cannot be observed reliably in a unit test,
// so this asserts on the source that the only comparison of the hashes is [subtle.ConstantTimeCompare].
func TestVerify_ConstantTimeComparison(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "longstate.go", nil, 0)
	require.NoError(t, err)

	var verify *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "Verify" {
			verify = fn
		}
	}
	require.NotNil(t, verify)

	last, ok := verify.Body.List[len(verify.Body.List)-1].(*ast.ReturnStmt)
	require.True(t, ok)
	require.Len(t, last.Results, 1)
	assert.Equal(t,
		"subtle.ConstantTimeCompare([]byte(hashOf(state)), []byte(stored)) == 1",
		types.ExprString(last.Results[0]),
	)

	// all other statements may only compare against empty values and never return true
	ast.Inspect(verify.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.BinaryExpr:
			if n.Op == token.EQL && types.ExprString(n.Y) != "1" {
				assert.Equal(t, `""`, types.ExprString(n.Y), "unexpected comparison %s", types.ExprString(n))
			}
		case *ast.ReturnStmt:
			if n != last {
				require.Len(t, n.Results, 1)
				assert.Equal(t, "false", types.ExprString(n.Results[0]))
			}
		}
		return true
	})
}
