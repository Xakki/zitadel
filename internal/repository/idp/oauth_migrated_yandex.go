package idp

import (
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
)

// OAuthIDPMigratedYandexEvent turns a generic OAuth identity provider into a Yandex ID one (fork).
// The ID of the provider is kept, therefore the links of the users and of the login policies stay valid.
// The payload is the complete one of [YandexIDPAddedEvent], so that readers of the Yandex provider
// do not depend on the events of the generic provider.
type OAuthIDPMigratedYandexEvent struct {
	YandexIDPAddedEvent
}

func NewOAuthIDPMigratedYandexEvent(
	base *eventstore.BaseEvent,
	id,
	name,
	clientID string,
	clientSecret *crypto.CryptoValue,
	scopes []string,
	options Options,
) *OAuthIDPMigratedYandexEvent {
	return &OAuthIDPMigratedYandexEvent{
		YandexIDPAddedEvent: *NewYandexIDPAddedEvent(base, id, name, clientID, clientSecret, scopes, options),
	}
}

func OAuthIDPMigratedYandexEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := YandexIDPAddedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &OAuthIDPMigratedYandexEvent{YandexIDPAddedEvent: *e.(*YandexIDPAddedEvent)}, nil
}
