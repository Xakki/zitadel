package instance

import (
	"context"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/idp"
)

// Events of the fork identity providers. Their types use the namespace "instance.idp.ext.*"
// to stay clear of upstream event types. A provider is removed with the [IDPRemovedEvent].
const (
	YandexIDPAddedEventType   eventstore.EventType = "instance.idp.ext.yandex.added"
	YandexIDPChangedEventType eventstore.EventType = "instance.idp.ext.yandex.changed"
	VKIDIDPAddedEventType     eventstore.EventType = "instance.idp.ext.vkid.added"
	VKIDIDPChangedEventType   eventstore.EventType = "instance.idp.ext.vkid.changed"
	// OAuthIDPMigratedYandexEventType turns a generic OAuth provider into a Yandex ID one, keeping its ID.
	OAuthIDPMigratedYandexEventType eventstore.EventType = "instance.idp.ext.oauth.migrated.yandex"
)

func init() {
	eventstore.RegisterFilterEventMapper(AggregateType, YandexIDPAddedEventType, YandexIDPAddedEventMapper)
	eventstore.RegisterFilterEventMapper(AggregateType, YandexIDPChangedEventType, YandexIDPChangedEventMapper)
	eventstore.RegisterFilterEventMapper(AggregateType, VKIDIDPAddedEventType, VKIDIDPAddedEventMapper)
	eventstore.RegisterFilterEventMapper(AggregateType, VKIDIDPChangedEventType, VKIDIDPChangedEventMapper)
	eventstore.RegisterFilterEventMapper(AggregateType, OAuthIDPMigratedYandexEventType, OAuthIDPMigratedYandexEventMapper)
}

type YandexIDPAddedEvent struct {
	idp.YandexIDPAddedEvent
}

func NewYandexIDPAddedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	clientSecret *crypto.CryptoValue,
	scopes []string,
	options idp.Options,
) *YandexIDPAddedEvent {
	return &YandexIDPAddedEvent{
		YandexIDPAddedEvent: *idp.NewYandexIDPAddedEvent(
			eventstore.NewBaseEventForPush(
				ctx,
				aggregate,
				YandexIDPAddedEventType,
			),
			id,
			name,
			clientID,
			clientSecret,
			scopes,
			options,
		),
	}
}

func YandexIDPAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := idp.YandexIDPAddedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &YandexIDPAddedEvent{YandexIDPAddedEvent: *e.(*idp.YandexIDPAddedEvent)}, nil
}

type YandexIDPChangedEvent struct {
	idp.YandexIDPChangedEvent
}

func NewYandexIDPChangedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id string,
	changes []idp.YandexIDPChanges,
) (*YandexIDPChangedEvent, error) {
	changedEvent, err := idp.NewYandexIDPChangedEvent(
		eventstore.NewBaseEventForPush(
			ctx,
			aggregate,
			YandexIDPChangedEventType,
		),
		id,
		changes,
	)
	if err != nil {
		return nil, err
	}
	return &YandexIDPChangedEvent{YandexIDPChangedEvent: *changedEvent}, nil
}

func YandexIDPChangedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := idp.YandexIDPChangedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &YandexIDPChangedEvent{YandexIDPChangedEvent: *e.(*idp.YandexIDPChangedEvent)}, nil
}

type VKIDIDPAddedEvent struct {
	idp.VKIDIDPAddedEvent
}

func NewVKIDIDPAddedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	serviceToken *crypto.CryptoValue,
	scopes []string,
	options idp.Options,
) *VKIDIDPAddedEvent {
	return &VKIDIDPAddedEvent{
		VKIDIDPAddedEvent: *idp.NewVKIDIDPAddedEvent(
			eventstore.NewBaseEventForPush(
				ctx,
				aggregate,
				VKIDIDPAddedEventType,
			),
			id,
			name,
			clientID,
			serviceToken,
			scopes,
			options,
		),
	}
}

func VKIDIDPAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := idp.VKIDIDPAddedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &VKIDIDPAddedEvent{VKIDIDPAddedEvent: *e.(*idp.VKIDIDPAddedEvent)}, nil
}

type VKIDIDPChangedEvent struct {
	idp.VKIDIDPChangedEvent
}

func NewVKIDIDPChangedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id string,
	changes []idp.VKIDIDPChanges,
) (*VKIDIDPChangedEvent, error) {
	changedEvent, err := idp.NewVKIDIDPChangedEvent(
		eventstore.NewBaseEventForPush(
			ctx,
			aggregate,
			VKIDIDPChangedEventType,
		),
		id,
		changes,
	)
	if err != nil {
		return nil, err
	}
	return &VKIDIDPChangedEvent{VKIDIDPChangedEvent: *changedEvent}, nil
}

func VKIDIDPChangedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := idp.VKIDIDPChangedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &VKIDIDPChangedEvent{VKIDIDPChangedEvent: *e.(*idp.VKIDIDPChangedEvent)}, nil
}

type OAuthIDPMigratedYandexEvent struct {
	idp.OAuthIDPMigratedYandexEvent
}

func NewOAuthIDPMigratedYandexEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	clientSecret *crypto.CryptoValue,
	scopes []string,
	options idp.Options,
) *OAuthIDPMigratedYandexEvent {
	return &OAuthIDPMigratedYandexEvent{
		OAuthIDPMigratedYandexEvent: *idp.NewOAuthIDPMigratedYandexEvent(
			eventstore.NewBaseEventForPush(
				ctx,
				aggregate,
				OAuthIDPMigratedYandexEventType,
			),
			id,
			name,
			clientID,
			clientSecret,
			scopes,
			options,
		),
	}
}

func OAuthIDPMigratedYandexEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := idp.OAuthIDPMigratedYandexEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &OAuthIDPMigratedYandexEvent{OAuthIDPMigratedYandexEvent: *e.(*idp.OAuthIDPMigratedYandexEvent)}, nil
}
