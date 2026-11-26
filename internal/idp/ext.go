package idp

import (
	"net/url"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// This file defines optional extensions of the [Provider] and [Session] interfaces.
// Callers check for them in the default branch of their type switches,
// so that a provider implementing them needs no dedicated case.

// CallbackSessionProvider is implemented by providers which need the raw query of the callback request,
// e.g. to verify the returned state or to read additional parameters.
type CallbackSessionProvider interface {
	Provider
	// CallbackSession returns the session used to retrieve the user after the callback.
	// idpArguments are the [Session.PersistentParameters] stored after [Provider.BeginAuth].
	CallbackSession(code string, query url.Values, idpArguments map[string]any) (Session, error)
}

// UserInitializer is implemented by providers whose stored user can be unmarshalled again.
type UserInitializer interface {
	// InitUser returns an empty user to unmarshal into.
	InitUser() User
}

// TokenSession is implemented by sessions which expose the tokens returned by the identity provider.
type TokenSession interface {
	// Tokens returns nil if no tokens were retrieved.
	Tokens() *oidc.Tokens[*oidc.IDTokenClaims]
}
