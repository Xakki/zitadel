package idp

import (
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// VKIDIDPAddedEvent adds a VK ID identity provider (fork).
// The JSON keys are persisted in the event store and must never change.
type VKIDIDPAddedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	ClientID string `json:"clientId"`
	// ServiceToken is only set for confidential VK ID applications.
	ServiceToken *crypto.CryptoValue `json:"serviceToken,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
	Options
}

func NewVKIDIDPAddedEvent(
	base *eventstore.BaseEvent,
	id,
	name,
	clientID string,
	serviceToken *crypto.CryptoValue,
	scopes []string,
	options Options,
) *VKIDIDPAddedEvent {
	return &VKIDIDPAddedEvent{
		BaseEvent:    *base,
		ID:           id,
		Name:         name,
		ClientID:     clientID,
		ServiceToken: serviceToken,
		Scopes:       scopes,
		Options:      options,
	}
}

func (e *VKIDIDPAddedEvent) Payload() interface{} {
	return e
}

func (e *VKIDIDPAddedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func VKIDIDPAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &VKIDIDPAddedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "EXTIDP-Ev5bT9", "unable to unmarshal event")
	}

	return e, nil
}

// VKIDIDPChangedEvent changes a VK ID identity provider (fork). Only set fields are changed.
type VKIDIDPChangedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID           string              `json:"id"`
	Name         *string             `json:"name,omitempty"`
	ClientID     *string             `json:"clientId,omitempty"`
	ServiceToken *crypto.CryptoValue `json:"serviceToken,omitempty"`
	// RemoveServiceToken removes the service token, as a nil ServiceToken leaves it unchanged.
	RemoveServiceToken bool     `json:"removeServiceToken,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
	OptionChanges
}

func NewVKIDIDPChangedEvent(
	base *eventstore.BaseEvent,
	id string,
	changes []VKIDIDPChanges,
) (*VKIDIDPChangedEvent, error) {
	if len(changes) == 0 {
		return nil, zerrors.ThrowPreconditionFailed(nil, "EXTIDP-Vn8dQ4", "Errors.NoChangesFound")
	}
	changedEvent := &VKIDIDPChangedEvent{
		BaseEvent: *base,
		ID:        id,
	}
	for _, change := range changes {
		change(changedEvent)
	}
	return changedEvent, nil
}

type VKIDIDPChanges func(*VKIDIDPChangedEvent)

func ChangeVKIDName(name string) VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.Name = &name
	}
}

func ChangeVKIDClientID(clientID string) VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.ClientID = &clientID
	}
}

func ChangeVKIDServiceToken(serviceToken *crypto.CryptoValue) VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.ServiceToken = serviceToken
	}
}

func ChangeVKIDRemoveServiceToken() VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.RemoveServiceToken = true
	}
}

func ChangeVKIDScopes(scopes []string) VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.Scopes = scopes
	}
}

func ChangeVKIDOptions(options OptionChanges) VKIDIDPChanges {
	return func(e *VKIDIDPChangedEvent) {
		e.OptionChanges = options
	}
}

func (e *VKIDIDPChangedEvent) Payload() interface{} {
	return e
}

func (e *VKIDIDPChangedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func VKIDIDPChangedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &VKIDIDPChangedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "EXTIDP-Ev1hP6", "unable to unmarshal event")
	}

	return e, nil
}
