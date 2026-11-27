package login

import (
	"context"
	"net/url"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Sign-in with the fork identity providers Yandex ID and VK ID, see [domain.IsExtIDPType].

// extProvider builds the provider of a fork identity provider type.
func (l *Login) extProvider(ctx context.Context, identityProvider *query.IDPTemplate) (idp.Provider, error) {
	switch identityProvider.Type {
	case domain.IDPTypeYandex:
		return l.yandexProvider(ctx, identityProvider)
	case domain.IDPTypeVKID:
		return l.vkidProvider(ctx, identityProvider)
	default:
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Lt5hN2", "Errors.ExternalIDP.IDPTypeNotImplemented")
	}
}

// yandexProvider returns a nil interface together with every error.
func (l *Login) yandexProvider(ctx context.Context, identityProvider *query.IDPTemplate) (idp.Provider, error) {
	config := identityProvider.YandexIDPTemplate
	if config == nil {
		return nil, zerrors.ThrowInternal(nil, "EXTIDP-Ly8cD4", "Errors.Internal")
	}
	secret, err := crypto.DecryptString(config.ClientSecret, l.idpConfigAlg)
	if err != nil {
		return nil, err
	}
	provider, err := yandex.New(
		config.ClientID,
		secret,
		l.baseURL(ctx)+EndpointExternalLoginCallback,
		config.Scopes,
		l.httpClient,
	)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

// vkidProvider returns a nil interface together with every error.
func (l *Login) vkidProvider(ctx context.Context, identityProvider *query.IDPTemplate) (idp.Provider, error) {
	config := identityProvider.VKIDIDPTemplate
	if config == nil {
		return nil, zerrors.ThrowInternal(nil, "EXTIDP-Lv3kR9", "Errors.Internal")
	}
	// a public VK ID application has no service token
	var serviceToken string
	if config.ServiceToken != nil {
		var err error
		serviceToken, err = crypto.DecryptString(config.ServiceToken, l.idpConfigAlg)
		if err != nil {
			return nil, err
		}
	}
	provider, err := vkid.New(
		config.ClientID,
		serviceToken,
		l.baseURL(ctx)+EndpointExternalLoginCallback,
		config.Scopes,
		l.httpClient,
	)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

// callbackAuthRequest returns the auth request addressed by the state of a callback request,
// like authRequestByID does for the ID of an auth request.
// The lookup keeps the binding of the auth request to the user agent.
//
// The state usually is the ID of the auth request. A provider requiring a long state (VK ID, see package longstate)
// sends "<authRequestID>-<nonce>" instead and stores the hash of that state with the auth request. Therefore
//   - a long state only addresses an auth request which stores a hash, and only if the state matches it,
//   - an auth request which stores a hash is not addressed by any other state, e.g. its plain ID.
//
// Everything else is handled like an unknown state: the auth request is not returned,
// so that the caller is not able to change or render it.
// The checks of [idp.CallbackSessionProvider.CallbackSession] additionally apply.
func callbackAuthRequest(
	ctx context.Context,
	state, userAgentID string,
	authRequestByID func(ctx context.Context, id, userAgentID string) (*domain.AuthRequest, error),
) (*domain.AuthRequest, error) {
	authRequestID, long := longstate.Split(state)
	authReq, err := authRequestByID(ctx, authRequestID, userAgentID)
	if authReq == nil {
		return nil, err
	}
	stateHash, requiresLongState := authReq.SelectedIDPConfigArgs[vkid.StateHashParam]
	if long != requiresLongState || (long && !longstate.Verify(state, stateHash)) {
		return nil, zerrors.ThrowNotFound(nil, "EXTIDP-La2sQ7", "Errors.AuthRequest.NotFound")
	}
	// the auth request is also returned together with an error, as the caller handles that case
	return authReq, err
}

// checkLongStateIDPType rejects a long state for an identity provider type which is not able to verify it.
func checkLongStateIDPType(idpType domain.IDPType, state string) error {
	if _, long := longstate.Split(state); !long || domain.IsExtIDPType(idpType) {
		return nil
	}
	return zerrors.ThrowInvalidArgument(nil, "EXTIDP-Lw6pB1", "Errors.AuthRequest.NotFound")
}

// extCallbackSession returns the session of a fork identity provider used to retrieve the user after the callback.
// It fails if the callback request is not acceptable to the provider.
// idpArguments are only read, as they belong to the (cached) auth request.
func extCallbackSession(provider idp.Provider, code string, query url.Values, idpArguments map[string]any) (idp.Session, error) {
	callbackProvider, ok := provider.(idp.CallbackSessionProvider)
	if !ok {
		return nil, zerrors.ThrowUnimplemented(nil, "EXTIDP-Lc4mV8", "Errors.ExternalIDP.IDPTypeNotImplemented")
	}
	return callbackProvider.CallbackSession(code, query, idpArguments)
}
