package idp

import (
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// YandexIDPAddedEvent adds a Yandex ID identity provider (fork).
// The JSON keys are persisted in the event store and must never change.
type YandexIDPAddedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID           string              `json:"id"`
	Name         string              `json:"name,omitempty"`
	ClientID     string              `json:"clientId"`
	ClientSecret *crypto.CryptoValue `json:"clientSecret"`
	Scopes       []string            `json:"scopes,omitempty"`
	// LegacyIDAttribute is the user info attribute which a migrated generic OAuth provider used as user ID.
	// It is part of the payload contract only: adding a provider never sets it, and only providers
	// with the user ID attribute of Yandex ID can be migrated.
	LegacyIDAttribute string `json:"legacyIdAttribute,omitempty"`
	Options
}

func NewYandexIDPAddedEvent(
	base *eventstore.BaseEvent,
	id,
	name,
	clientID string,
	clientSecret *crypto.CryptoValue,
	scopes []string,
	options Options,
) *YandexIDPAddedEvent {
	return &YandexIDPAddedEvent{
		BaseEvent:    *base,
		ID:           id,
		Name:         name,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
		Options:      options,
	}
}

func (e *YandexIDPAddedEvent) Payload() interface{} {
	return e
}

func (e *YandexIDPAddedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func YandexIDPAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &YandexIDPAddedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "EXTIDP-Ey3aK8", "unable to unmarshal event")
	}

	return e, nil
}

// YandexIDPChangedEvent changes a Yandex ID identity provider (fork). Only set fields are changed.
type YandexIDPChangedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID           string              `json:"id"`
	Name         *string             `json:"name,omitempty"`
	ClientID     *string             `json:"clientId,omitempty"`
	ClientSecret *crypto.CryptoValue `json:"clientSecret,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
	OptionChanges
}

func NewYandexIDPChangedEvent(
	base *eventstore.BaseEvent,
	id string,
	changes []YandexIDPChanges,
) (*YandexIDPChangedEvent, error) {
	if len(changes) == 0 {
		return nil, zerrors.ThrowPreconditionFailed(nil, "EXTIDP-Yn2cW5", "Errors.NoChangesFound")
	}
	changedEvent := &YandexIDPChangedEvent{
		BaseEvent: *base,
		ID:        id,
	}
	for _, change := range changes {
		change(changedEvent)
	}
	return changedEvent, nil
}

type YandexIDPChanges func(*YandexIDPChangedEvent)

func ChangeYandexName(name string) YandexIDPChanges {
	return func(e *YandexIDPChangedEvent) {
		e.Name = &name
	}
}

func ChangeYandexClientID(clientID string) YandexIDPChanges {
	return func(e *YandexIDPChangedEvent) {
		e.ClientID = &clientID
	}
}

func ChangeYandexClientSecret(clientSecret *crypto.CryptoValue) YandexIDPChanges {
	return func(e *YandexIDPChangedEvent) {
		e.ClientSecret = clientSecret
	}
}

func ChangeYandexScopes(scopes []string) YandexIDPChanges {
	return func(e *YandexIDPChangedEvent) {
		e.Scopes = scopes
	}
}

func ChangeYandexOptions(options OptionChanges) YandexIDPChanges {
	return func(e *YandexIDPChangedEvent) {
		e.OptionChanges = options
	}
}

func (e *YandexIDPChangedEvent) Payload() interface{} {
	return e
}

func (e *YandexIDPChangedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func YandexIDPChangedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &YandexIDPChangedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "EXTIDP-Ey7mR2", "unable to unmarshal event")
	}

	return e, nil
}
