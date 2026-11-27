package command

import (
	"context"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
)

type InstanceYandexIDPWriteModel struct {
	YandexIDPWriteModel
}

func NewYandexInstanceIDPWriteModel(instanceID, id string) *InstanceYandexIDPWriteModel {
	return &InstanceYandexIDPWriteModel{
		YandexIDPWriteModel{
			WriteModel: eventstore.WriteModel{
				AggregateID:   instanceID,
				ResourceOwner: instanceID,
			},
			ID: id,
		},
	}
}

func (wm *InstanceYandexIDPWriteModel) AppendEvents(events ...eventstore.Event) {
	for _, event := range events {
		switch e := event.(type) {
		case *instance.YandexIDPAddedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.YandexIDPAddedEvent)
		case *instance.YandexIDPChangedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.YandexIDPChangedEvent)
		case *instance.OAuthIDPMigratedYandexEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.OAuthIDPMigratedYandexEvent)
		case *instance.IDPRemovedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.RemovedEvent)
		}
	}
}

func (wm *InstanceYandexIDPWriteModel) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		ResourceOwner(wm.ResourceOwner).
		AddQuery().
		AggregateTypes(instance.AggregateType).
		AggregateIDs(wm.AggregateID).
		EventTypes(
			instance.YandexIDPAddedEventType,
			instance.YandexIDPChangedEventType,
			instance.OAuthIDPMigratedYandexEventType,
			instance.IDPRemovedEventType,
		).
		EventData(map[string]interface{}{"id": wm.ID}).
		Builder()
}

// NewChangedEvent returns nil if there is nothing to change.
func (wm *InstanceYandexIDPWriteModel) NewChangedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	clientSecretString string,
	secretCrypto crypto.EncryptionAlgorithm,
	scopes []string,
	options idp.Options,
) (*instance.YandexIDPChangedEvent, error) {
	changes, err := wm.NewChanges(name, clientID, clientSecretString, secretCrypto, scopes, options)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return instance.NewYandexIDPChangedEvent(ctx, aggregate, id, changes)
}

type InstanceVKIDIDPWriteModel struct {
	VKIDIDPWriteModel
}

func NewVKIDInstanceIDPWriteModel(instanceID, id string) *InstanceVKIDIDPWriteModel {
	return &InstanceVKIDIDPWriteModel{
		VKIDIDPWriteModel{
			WriteModel: eventstore.WriteModel{
				AggregateID:   instanceID,
				ResourceOwner: instanceID,
			},
			ID: id,
		},
	}
}

func (wm *InstanceVKIDIDPWriteModel) AppendEvents(events ...eventstore.Event) {
	for _, event := range events {
		switch e := event.(type) {
		case *instance.VKIDIDPAddedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.VKIDIDPAddedEvent)
		case *instance.VKIDIDPChangedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.VKIDIDPChangedEvent)
		case *instance.IDPRemovedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.RemovedEvent)
		}
	}
}

func (wm *InstanceVKIDIDPWriteModel) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		ResourceOwner(wm.ResourceOwner).
		AddQuery().
		AggregateTypes(instance.AggregateType).
		AggregateIDs(wm.AggregateID).
		EventTypes(
			instance.VKIDIDPAddedEventType,
			instance.VKIDIDPChangedEventType,
			instance.IDPRemovedEventType,
		).
		EventData(map[string]interface{}{"id": wm.ID}).
		Builder()
}

// NewChangedEvent returns nil if there is nothing to change.
func (wm *InstanceVKIDIDPWriteModel) NewChangedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	serviceTokenString string,
	removeServiceToken bool,
	secretCrypto crypto.EncryptionAlgorithm,
	scopes []string,
	options idp.Options,
) (*instance.VKIDIDPChangedEvent, error) {
	changes, err := wm.NewChanges(name, clientID, serviceTokenString, removeServiceToken, secretCrypto, scopes, options)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return instance.NewVKIDIDPChangedEvent(ctx, aggregate, id, changes)
}
