// Package longstate builds and verifies OAuth 2.0 state parameters for identity providers
// which require a long state, e.g. VK ID with at least 32 characters.
//
// A long state has the form "<id>-<nonce>". The id is the one of the IdP intent or auth request,
// so that the callback can find it. The nonce is random. Only a hash of the whole state is stored.
package longstate

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"

	"github.com/zitadel/zitadel/internal/zerrors"
)

// nonceBytes is the size of the random part of a state (128 bit).
const nonceBytes = 16

var (
	// idRegexp does not allow "-", which separates the id from the nonce.
	idRegexp    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	stateRegexp = regexp.MustCompile(`^([A-Za-z0-9_]{1,64})-([0-9a-f]{32})$`)
)

// New returns the state "<id>-<32 lowercase hex characters>" with a cryptographically random nonce,
// together with the hex encoded SHA-256 hash of the state.
// The hash must be stored and later be passed to [Verify].
// The id must consist of 1 to 64 characters out of A-Z, a-z, 0-9 and "_".
func New(id string) (state, hash string, err error) {
	if !idRegexp.MatchString(id) {
		return "", "", zerrors.ThrowInvalidArgument(nil, "EXTIDP-Lq7wZ2", "Errors.Intent.IDPInvalid")
	}
	nonce := make([]byte, nonceBytes)
	if _, err = rand.Read(nonce); err != nil {
		return "", "", zerrors.ThrowInternal(err, "EXTIDP-Nc4kR8", "Errors.Internal")
	}
	state = id + "-" + hex.EncodeToString(nonce)
	return state, hashOf(state), nil
}

// Split returns the id part of a long state and true.
// Any other state is returned unchanged together with false.
//
// Split does not verify anything, use [Verify] for that.
func Split(state string) (id string, long bool) {
	matches := stateRegexp.FindStringSubmatch(state)
	if matches == nil {
		return state, false
	}
	return matches[1], true
}

// Verify reports whether the hash of the state equals the stored hash.
// The hashes are compared in constant time.
// storedHash is typed any, as it comes from stored persistent parameters;
// anything but a non-empty string never matches.
func Verify(state string, storedHash any) bool {
	stored, ok := storedHash.(string)
	if !ok || state == "" || stored == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashOf(state)), []byte(stored)) == 1
}

func hashOf(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}
