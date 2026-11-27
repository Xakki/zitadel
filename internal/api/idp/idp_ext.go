package idp

import (
	"context"
	"net/url"

	"github.com/zitadel/zitadel/internal/command"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Hooks of the callback handler for providers which implement the optional interfaces of the idp package.

// activeCallbackIntent returns the intent addressed by the state of a callback request,
// like getActiveIntent ([command.Commands.GetActiveIntent]) does for the ID of an intent.
//
// The state usually is the ID of the intent. A provider requiring a long state (VK ID, see package longstate)
// sends "<intentID>-<nonce>" instead and stores the hash of that state with the intent. Therefore
//   - a long state only addresses an intent which stores a hash, and only if the state matches it,
//   - an intent which stores a hash is not addressed by any other state, e.g. its plain ID.
//
// Everything else is handled like an unknown state, before anything of the intent is used:
// the intent is neither returned nor failed, and the caller is not redirected to its URLs.
// The checks of [idp.CallbackSessionProvider.CallbackSession] additionally apply.
func activeCallbackIntent(
	ctx context.Context,
	state string,
	getActiveIntent func(ctx context.Context, intentID string) (*command.IDPIntentWriteModel, error),
) (*command.IDPIntentWriteModel, error) {
	intentID, long := longstate.Split(state)
	intent, err := getActiveIntent(ctx, intentID)
	if intent == nil {
		return nil, err
	}
	stateHash, requiresLongState := intent.IDPArguments[vkid.StateHashParam]
	if long != requiresLongState || (long && !longstate.Verify(state, stateHash)) {
		return nil, zerrors.ThrowNotFound(nil, "EXTIDP-Cb4sW1", "Errors.Intent.NotStarted")
	}
	// a finished intent is returned together with an error, to be able to redirect to its failure URL
	return intent, err
}

// checkLongStateProvider rejects a long state for a provider which is not able to verify it.
func checkLongStateProvider(identityProvider idp.Provider, state string) error {
	if _, long := longstate.Split(state); !long {
		return nil
	}
	if _, ok := identityProvider.(idp.CallbackSessionProvider); ok {
		return nil
	}
	return zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cb7nR3", "Errors.Intent.ResponseInvalid")
}

// callbackSession returns the session of a provider without a dedicated case in [Handler.fetchIDPUserFromCode].
func callbackSession(identityProvider idp.Provider, code string, query url.Values, idpArguments map[string]any) (idp.Session, error) {
	provider, ok := identityProvider.(idp.CallbackSessionProvider)
	if !ok {
		return nil, zerrors.ThrowUnimplemented(nil, "IDP-SSDg", "Errors.ExternalIDP.IDPTypeNotImplemented")
	}
	return provider.CallbackSession(code, query, idpArguments)
}
