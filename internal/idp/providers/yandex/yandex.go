// Package yandex implements the Yandex ID identity provider
// using the generic [oauth.Provider] (OAuth 2.0 generic provider).
//
// https://yandex.ru/dev/id/doc/en/
package yandex

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const (
	authURL  = "https://oauth.yandex.com/authorize"
	tokenURL = "https://oauth.yandex.com/token"
	userURL  = "https://login.yandex.ru/info?format=json"
	name     = "Yandex"
)

var (
	_ idp.CallbackSessionProvider = (*Provider)(nil)
	_ idp.UserInitializer         = (*Provider)(nil)
)

// defaultScopes are requested if no scopes are configured.
// Yandex does not accept the OIDC scopes `openid`, `profile` and `email`.
var defaultScopes = []string{"login:email", "login:info"}

// DefaultScopes returns the scopes requested if no scopes are configured.
func DefaultScopes() []string {
	return slices.Clone(defaultScopes)
}

// Provider is the [idp.Provider] implementation for Yandex ID
type Provider struct {
	*oauth.Provider
}

// New creates a Yandex ID provider using the [oauth.Provider] (OAuth 2.0 generic provider).
// PKCE is always used. Without scopes, [DefaultScopes] are requested.
func New(clientID, secret, callbackURL string, scopes []string, httpClient *http.Client, options ...oauth.ProviderOpts) (*Provider, error) {
	if len(scopes) == 0 {
		scopes = DefaultScopes()
	}
	if httpClient == nil {
		httpClient = httphelper.DefaultHTTPClient
	}
	oauthProvider, err := oauth.New(
		newConfig(clientID, secret, callbackURL, scopes),
		name,
		userURL,
		func() idp.User {
			return new(User)
		},
		httpClient,
		append([]oauth.ProviderOpts{oauth.WithRelyingPartyOption(rp.WithPKCE(nil))}, options...)...,
	)
	if err != nil {
		return nil, err
	}
	return &Provider{Provider: oauthProvider}, nil
}

func newConfig(clientID, secret, callbackURL string, scopes []string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: secret,
		RedirectURL:  callbackURL,
		Endpoint: oauth2.Endpoint{
			AuthURL:  authURL,
			TokenURL: tokenURL,
		},
		Scopes: scopes,
	}
}

// CallbackSession implements the [idp.CallbackSessionProvider] interface.
//
// Yandex ID uses the state as passed to BeginAuth. A long state (see package longstate)
// was therefore not created by this provider and is rejected, as it cannot be verified.
func (p *Provider) CallbackSession(code string, query url.Values, idpArguments map[string]any) (idp.Session, error) {
	for _, state := range query["state"] {
		if _, long := longstate.Split(state); long {
			return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-state", "Errors.Intent.ResponseInvalid")
		}
	}
	return &Session{OAuthSession: oauth.NewSession(p.Provider, code, idpArguments)}, nil
}

// InitUser implements the [idp.UserInitializer] interface.
func (p *Provider) InitUser() idp.User {
	return new(User)
}
