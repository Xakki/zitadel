// Package vkid implements the VK ID identity provider.
//
// VK ID uses the OAuth 2.0 authorization code flow with PKCE, but differs from it in a way
// the generic OAuth provider cannot handle:
//   - the state must consist of at least 32 characters (see package longstate),
//   - the callback returns a `device_id`, which is required for the code exchange,
//   - confidential apps authenticate with a `service_token` parameter instead of a client secret,
//   - the user info endpoint expects a POST form.
//
// https://id.vk.com/about/business/go/docs/en/vkid/latest/vk-id/connect/api-description
package vkid

import (
	"context"
	"net/http"
	"net/url"
	"slices"

	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const (
	authURL     = "https://id.vk.ru/authorize"
	tokenURL    = "https://id.vk.ru/oauth2/auth"
	userInfoURL = "https://id.vk.ru/oauth2/user_info"
	name        = "VK ID"

	// maxDeviceIDLength limits the device_id of the callback.
	maxDeviceIDLength = 200
)

// StateHashParam is the key of the state hash in the [idp.Session.PersistentParameters].
// The code verifier is stored with the key [oauth.CodeVerifier].
const StateHashParam = "vkidStateHash"

var (
	_ idp.CallbackSessionProvider = (*Provider)(nil)
	_ idp.UserInitializer         = (*Provider)(nil)
)

// Provider is the [idp.Provider] implementation for VK ID
type Provider struct {
	clientID     string
	serviceToken string
	redirectURI  string
	scopes       []string
	httpClient   *http.Client

	isLinkingAllowed  bool
	isCreationAllowed bool
	isAutoCreation    bool
	isAutoUpdate      bool
}

// Option configures the [Provider].
type Option func(*Provider)

// WithLinkingAllowed allows end users to link the federated user to an existing one.
func WithLinkingAllowed() Option {
	return func(p *Provider) {
		p.isLinkingAllowed = true
	}
}

// WithCreationAllowed allows end users to create a new user using the federated information.
func WithCreationAllowed() Option {
	return func(p *Provider) {
		p.isCreationAllowed = true
	}
}

// WithAutoCreation enables that federated users are automatically created if not already existing.
func WithAutoCreation() Option {
	return func(p *Provider) {
		p.isAutoCreation = true
	}
}

// WithAutoUpdate enables that information retrieved from the provider is automatically used to update
// the existing user on each authentication.
func WithAutoUpdate() Option {
	return func(p *Provider) {
		p.isAutoUpdate = true
	}
}

// New creates a VK ID provider.
// The serviceToken is required for confidential apps and must be empty for public apps.
// The scopes are requested as passed. Without scopes VK ID grants the default permissions
// of the app, which do not include the email.
func New(clientID, serviceToken, redirectURI string, scopes []string, httpClient *http.Client, opts ...Option) (*Provider, error) {
	if clientID == "" {
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Vn6bK4", "Errors.IDP.ClientIDMissing")
	}
	if httpClient == nil {
		httpClient = httphelper.DefaultHTTPClient
	}
	provider := &Provider{
		clientID:     clientID,
		serviceToken: serviceToken,
		redirectURI:  redirectURI,
		scopes:       slices.Clone(scopes),
		httpClient:   httpClient,
	}
	for _, opt := range opts {
		opt(provider)
	}
	return provider, nil
}

// Name implements the [idp.Provider] interface
func (p *Provider) Name() string {
	return name
}

// BeginAuth implements the [idp.Provider] interface.
// It will create a [Session] with an authorization request as AuthURL.
// The state of the request is a long state built from the passed state.
//
// All params are ignored: VK ID does not support a login_hint,
// and no prompt is sent as VK ID only accepts some of the OIDC values.
func (p *Provider) BeginAuth(_ context.Context, state string, _ ...idp.Parameter) (idp.Session, error) {
	longState, stateHash, err := longstate.New(state)
	if err != nil {
		return nil, err
	}
	codeVerifier := oauth2.GenerateVerifier()
	return &Session{
		AuthURL:      p.oauthConfig().AuthCodeURL(longState, oauth2.S256ChallengeOption(codeVerifier)),
		CodeVerifier: codeVerifier,
		StateHash:    stateHash,
		provider:     p,
	}, nil
}

// CallbackSession implements the [idp.CallbackSessionProvider] interface.
// It fails if the state of the query does not match the state hash of the idpArguments,
// or if the device_id, the code or the code verifier is missing.
func (p *Provider) CallbackSession(code string, query url.Values, idpArguments map[string]any) (idp.Session, error) {
	state := query.Get("state")
	if !longstate.Verify(state, idpArguments[StateHashParam]) {
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-state", "Errors.Intent.ResponseInvalid")
	}
	deviceID := query.Get("device_id")
	if deviceID == "" || len(deviceID) > maxDeviceIDLength {
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Vd9sP5", "Errors.Intent.ResponseInvalid")
	}
	if code == "" {
		return nil, zerrors.ThrowInvalidArgument(oauth.ErrCodeMissing, "EXTIDP-Vc8mT2", "Errors.Intent.ResponseInvalid")
	}
	codeVerifier, _ := idpArguments[oauth.CodeVerifier].(string)
	if codeVerifier == "" {
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Vv1xJ8", "Errors.Intent.ResponseInvalid")
	}
	stateHash, _ := idpArguments[StateHashParam].(string)
	return &Session{
		CodeVerifier: codeVerifier,
		StateHash:    stateHash,
		Code:         code,
		State:        state,
		DeviceID:     deviceID,
		provider:     p,
	}, nil
}

// InitUser implements the [idp.UserInitializer] interface.
func (p *Provider) InitUser() idp.User {
	return new(User)
}

// IsLinkingAllowed implements the [idp.Provider] interface.
func (p *Provider) IsLinkingAllowed() bool {
	return p.isLinkingAllowed
}

// IsCreationAllowed implements the [idp.Provider] interface.
func (p *Provider) IsCreationAllowed() bool {
	return p.isCreationAllowed
}

// IsAutoCreation implements the [idp.Provider] interface.
func (p *Provider) IsAutoCreation() bool {
	return p.isAutoCreation
}

// IsAutoUpdate implements the [idp.Provider] interface.
func (p *Provider) IsAutoUpdate() bool {
	return p.isAutoUpdate
}

// oauthConfig has no client secret. With [oauth2.AuthStyleInParams] only the client_id is sent
// and no Authorization header.
func (p *Provider) oauthConfig() *oauth2.Config {
	return &oauth2.Config{
		ClientID:    p.clientID,
		RedirectURL: p.redirectURI,
		Scopes:      p.scopes,
		Endpoint: oauth2.Endpoint{
			AuthURL:   authURL,
			TokenURL:  tokenURL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}
}
