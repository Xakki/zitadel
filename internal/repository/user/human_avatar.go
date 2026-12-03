package user

import (
	"context"

	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/asset"
)

const (
	avatarEventPrefix         = humanEventPrefix + "avatar."
	HumanAvatarAddedType      = avatarEventPrefix + "added"
	HumanAvatarRemovedType    = avatarEventPrefix + "removed"
	HumanVKAvatarImportedType = avatarEventPrefix + "vk.imported"
)

type HumanAvatarAddedEvent struct {
	asset.AddedEvent
}

func NewHumanAvatarAddedEvent(ctx context.Context, aggregate *eventstore.Aggregate, storageKey string) *HumanAvatarAddedEvent {
	return &HumanAvatarAddedEvent{
		AddedEvent: *asset.NewAddedEvent(
			eventstore.NewBaseEventForPush(
				ctx,
				aggregate,
				HumanAvatarAddedType),
			storageKey),
	}
}

func HumanAvatarAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := asset.AddedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &HumanAvatarAddedEvent{AddedEvent: *e.(*asset.AddedEvent)}, nil
}

type HumanAvatarRemovedEvent struct {
	asset.RemovedEvent
}

func NewHumanAvatarRemovedEvent(ctx context.Context, aggregate *eventstore.Aggregate, storageKey string) *HumanAvatarRemovedEvent {
	return &HumanAvatarRemovedEvent{
		RemovedEvent: *asset.NewRemovedEvent(
			eventstore.NewBaseEventForPush(
				ctx,
				aggregate,
				HumanAvatarRemovedType),
			storageKey),
	}
}

func HumanAvatarRemovedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e, err := asset.RemovedEventMapper(event)
	if err != nil {
		return nil, err
	}

	return &HumanAvatarRemovedEvent{RemovedEvent: *e.(*asset.RemovedEvent)}, nil
}

type HumanVKAvatarImportedEvent struct {
	*eventstore.BaseEvent  `json:"-"`
	StoreKey               string `json:"storeKey"`
	ProviderID             string `json:"providerId"`
	ExpectedAvatarSequence uint64 `json:"expectedAvatarSequence"`
}

func NewHumanVKAvatarImportedEvent(ctx context.Context, aggregate *eventstore.Aggregate, storeKey, providerID string, expectedAvatarSequence uint64) *HumanVKAvatarImportedEvent {
	return &HumanVKAvatarImportedEvent{
		BaseEvent:              eventstore.NewBaseEventForPush(ctx, aggregate, HumanVKAvatarImportedType),
		StoreKey:               storeKey,
		ProviderID:             providerID,
		ExpectedAvatarSequence: expectedAvatarSequence,
	}
}

func (e *HumanVKAvatarImportedEvent) Payload() any { return e }

func (e *HumanVKAvatarImportedEvent) Fields() []*eventstore.FieldOperation { return nil }

func (e *HumanVKAvatarImportedEvent) UniqueConstraints() []*eventstore.UniqueConstraint { return nil }

func (e *HumanVKAvatarImportedEvent) SetBaseEvent(event *eventstore.BaseEvent) {
	e.BaseEvent = event
}
