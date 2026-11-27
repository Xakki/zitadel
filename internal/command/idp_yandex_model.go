package command

import (
	"net/http"
	"slices"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	providers "github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/repository/idp"
)

var _ IDP = (*InstanceYandexIDPWriteModel)(nil)

// YandexIDPWriteModel is the write model of a Yandex ID provider.
type YandexIDPWriteModel struct {
	eventstore.WriteModel

	ID           string
	Name         string
	ClientID     string
	ClientSecret *crypto.CryptoValue
	Scopes       []string
	idp.Options

	State domain.IDPState
}

func (wm *YandexIDPWriteModel) Reduce() error {
	for _, event := range wm.Events {
		switch e := event.(type) {
		case *idp.YandexIDPAddedEvent:
			wm.reduceAddedEvent(e)
		case *idp.YandexIDPChangedEvent:
			wm.reduceChangedEvent(e)
		case *idp.OAuthIDPMigratedYandexEvent:
			wm.reduceAddedEvent(&e.YandexIDPAddedEvent)
		case *idp.RemovedEvent:
			wm.State = domain.IDPStateRemoved
		}
	}
	return wm.WriteModel.Reduce()
}

func (wm *YandexIDPWriteModel) reduceAddedEvent(e *idp.YandexIDPAddedEvent) {
	wm.Name = e.Name
	wm.ClientID = e.ClientID
	wm.ClientSecret = e.ClientSecret
	wm.Scopes = e.Scopes
	wm.Options = e.Options
	wm.State = domain.IDPStateActive
}

func (wm *YandexIDPWriteModel) reduceChangedEvent(e *idp.YandexIDPChangedEvent) {
	if e.Name != nil {
		wm.Name = *e.Name
	}
	if e.ClientID != nil {
		wm.ClientID = *e.ClientID
	}
	if e.ClientSecret != nil {
		wm.ClientSecret = e.ClientSecret
	}
	if e.Scopes != nil {
		wm.Scopes = e.Scopes
	}
	wm.Options.ReduceChanges(e.OptionChanges)
}

// NewChanges returns the changes to reach the passed values.
// The client secret is only changed, and then encrypted, if it is not empty.
func (wm *YandexIDPWriteModel) NewChanges(
	name string,
	clientID string,
	clientSecretString string,
	secretCrypto crypto.EncryptionAlgorithm,
	scopes []string,
	options idp.Options,
) ([]idp.YandexIDPChanges, error) {
	changes := make([]idp.YandexIDPChanges, 0)
	if clientSecretString != "" {
		clientSecret, err := crypto.Crypt([]byte(clientSecretString), secretCrypto)
		if err != nil {
			return nil, err
		}
		changes = append(changes, idp.ChangeYandexClientSecret(clientSecret))
	}
	if wm.Name != name {
		changes = append(changes, idp.ChangeYandexName(name))
	}
	if wm.ClientID != clientID {
		changes = append(changes, idp.ChangeYandexClientID(clientID))
	}
	if !slices.Equal(wm.Scopes, scopes) {
		changes = append(changes, idp.ChangeYandexScopes(scopes))
	}

	opts := wm.Options.Changes(options)
	if !opts.IsZero() {
		changes = append(changes, idp.ChangeYandexOptions(opts))
	}
	return changes, nil
}

// ToProvider implements the [IDP] interface.
func (wm *YandexIDPWriteModel) ToProvider(callbackURL string, idpAlg crypto.EncryptionAlgorithm, httpClient *http.Client) (providers.Provider, error) {
	secret, err := crypto.DecryptString(wm.ClientSecret, idpAlg)
	if err != nil {
		return nil, err
	}
	opts := make([]oauth.ProviderOpts, 0, 4)
	if wm.IsCreationAllowed {
		opts = append(opts, oauth.WithCreationAllowed())
	}
	if wm.IsLinkingAllowed {
		opts = append(opts, oauth.WithLinkingAllowed())
	}
	if wm.IsAutoCreation {
		opts = append(opts, oauth.WithAutoCreation())
	}
	if wm.IsAutoUpdate {
		opts = append(opts, oauth.WithAutoUpdate())
	}
	provider, err := yandex.New(wm.ClientID, secret, callbackURL, wm.Scopes, httpClient, opts...)
	if err != nil {
		// a nil *yandex.Provider must not become a non-nil interface
		return nil, err
	}
	return provider, nil
}

// GetProviderOptions implements the [IDP] interface.
func (wm *YandexIDPWriteModel) GetProviderOptions() idp.Options {
	return wm.Options
}
