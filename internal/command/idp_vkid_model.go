package command

import (
	"net/http"
	"slices"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	providers "github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/repository/idp"
)

var _ IDP = (*InstanceVKIDIDPWriteModel)(nil)

// VKIDIDPWriteModel is the write model of a VK ID provider.
type VKIDIDPWriteModel struct {
	eventstore.WriteModel

	ID       string
	Name     string
	ClientID string
	// ServiceToken is nil for a public VK ID application.
	ServiceToken *crypto.CryptoValue
	Scopes       []string
	idp.Options

	State domain.IDPState
}

func (wm *VKIDIDPWriteModel) Reduce() error {
	for _, event := range wm.Events {
		switch e := event.(type) {
		case *idp.VKIDIDPAddedEvent:
			wm.reduceAddedEvent(e)
		case *idp.VKIDIDPChangedEvent:
			wm.reduceChangedEvent(e)
		case *idp.RemovedEvent:
			wm.State = domain.IDPStateRemoved
		}
	}
	return wm.WriteModel.Reduce()
}

func (wm *VKIDIDPWriteModel) reduceAddedEvent(e *idp.VKIDIDPAddedEvent) {
	wm.Name = e.Name
	wm.ClientID = e.ClientID
	wm.ServiceToken = e.ServiceToken
	wm.Scopes = e.Scopes
	wm.Options = e.Options
	wm.State = domain.IDPStateActive
}

func (wm *VKIDIDPWriteModel) reduceChangedEvent(e *idp.VKIDIDPChangedEvent) {
	if e.Name != nil {
		wm.Name = *e.Name
	}
	if e.ClientID != nil {
		wm.ClientID = *e.ClientID
	}
	if e.RemoveServiceToken {
		wm.ServiceToken = nil
	}
	if e.ServiceToken != nil {
		wm.ServiceToken = e.ServiceToken
	}
	if e.Scopes != nil {
		wm.Scopes = e.Scopes
	}
	wm.Options.ReduceChanges(e.OptionChanges)
}

// NewChanges returns the changes to reach the passed values.
// The service token is only changed, and then encrypted, if it is not empty.
// It is only removed if removeServiceToken is set and a token is stored.
func (wm *VKIDIDPWriteModel) NewChanges(
	name string,
	clientID string,
	serviceTokenString string,
	removeServiceToken bool,
	secretCrypto crypto.EncryptionAlgorithm,
	scopes []string,
	options idp.Options,
) ([]idp.VKIDIDPChanges, error) {
	changes := make([]idp.VKIDIDPChanges, 0)
	switch {
	case serviceTokenString != "":
		serviceToken, err := crypto.Crypt([]byte(serviceTokenString), secretCrypto)
		if err != nil {
			return nil, err
		}
		changes = append(changes, idp.ChangeVKIDServiceToken(serviceToken))
	case removeServiceToken && wm.ServiceToken != nil:
		changes = append(changes, idp.ChangeVKIDRemoveServiceToken())
	}
	if wm.Name != name {
		changes = append(changes, idp.ChangeVKIDName(name))
	}
	if wm.ClientID != clientID {
		changes = append(changes, idp.ChangeVKIDClientID(clientID))
	}
	if !slices.Equal(wm.Scopes, scopes) {
		changes = append(changes, idp.ChangeVKIDScopes(scopes))
	}

	opts := wm.Options.Changes(options)
	if !opts.IsZero() {
		changes = append(changes, idp.ChangeVKIDOptions(opts))
	}
	return changes, nil
}

// ToProvider implements the [IDP] interface.
// The provider never treats the email of VK ID as verified, see [idp.Options.AssumeEmailVerified].
func (wm *VKIDIDPWriteModel) ToProvider(callbackURL string, idpAlg crypto.EncryptionAlgorithm, httpClient *http.Client) (providers.Provider, error) {
	var serviceToken string
	if wm.ServiceToken != nil {
		var err error
		serviceToken, err = crypto.DecryptString(wm.ServiceToken, idpAlg)
		if err != nil {
			return nil, err
		}
	}
	opts := make([]vkid.Option, 0, 4)
	if wm.IsCreationAllowed {
		opts = append(opts, vkid.WithCreationAllowed())
	}
	if wm.IsLinkingAllowed {
		opts = append(opts, vkid.WithLinkingAllowed())
	}
	if wm.IsAutoCreation {
		opts = append(opts, vkid.WithAutoCreation())
	}
	if wm.IsAutoUpdate {
		opts = append(opts, vkid.WithAutoUpdate())
	}
	provider, err := vkid.New(wm.ClientID, serviceToken, callbackURL, wm.Scopes, httpClient, opts...)
	if err != nil {
		// a nil *vkid.Provider must not become a non-nil interface
		return nil, err
	}
	return provider, nil
}

// GetProviderOptions implements the [IDP] interface.
func (wm *VKIDIDPWriteModel) GetProviderOptions() idp.Options {
	return wm.Options
}
