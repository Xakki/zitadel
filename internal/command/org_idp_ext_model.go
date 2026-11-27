package command

import (
	"context"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/org"
)

type OrgYandexIDPWriteModel struct {
	YandexIDPWriteModel
}

func NewYandexOrgIDPWriteModel(orgID, id string) *OrgYandexIDPWriteModel {
	return &OrgYandexIDPWriteModel{
		YandexIDPWriteModel{
			WriteModel: eventstore.WriteModel{
				AggregateID:   orgID,
				ResourceOwner: orgID,
			},
			ID: id,
		},
	}
}

func (wm *OrgYandexIDPWriteModel) AppendEvents(events ...eventstore.Event) {
	for _, event := range events {
		switch e := event.(type) {
		case *org.YandexIDPAddedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.YandexIDPAddedEvent)
		case *org.YandexIDPChangedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.YandexIDPChangedEvent)
		case *org.OAuthIDPMigratedYandexEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.OAuthIDPMigratedYandexEvent)
		case *org.IDPRemovedEvent:
			wm.YandexIDPWriteModel.AppendEvents(&e.RemovedEvent)
		}
	}
}

func (wm *OrgYandexIDPWriteModel) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		ResourceOwner(wm.ResourceOwner).
		AddQuery().
		AggregateTypes(org.AggregateType).
		AggregateIDs(wm.AggregateID).
		EventTypes(
			org.YandexIDPAddedEventType,
			org.YandexIDPChangedEventType,
			org.OAuthIDPMigratedYandexEventType,
			org.IDPRemovedEventType,
		).
		EventData(map[string]interface{}{"id": wm.ID}).
		Builder()
}

// NewChangedEvent returns nil if there is nothing to change.
func (wm *OrgYandexIDPWriteModel) NewChangedEvent(
	ctx context.Context,
	aggregate *eventstore.Aggregate,
	id,
	name,
	clientID string,
	clientSecretString string,
	secretCrypto crypto.EncryptionAlgorithm,
	scopes []string,
	options idp.Options,
) (*org.YandexIDPChangedEvent, error) {
	changes, err := wm.NewChanges(name, clientID, clientSecretString, secretCrypto, scopes, options)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return org.NewYandexIDPChangedEvent(ctx, aggregate, id, changes)
}

type OrgVKIDIDPWriteModel struct {
	VKIDIDPWriteModel
}

func NewVKIDOrgIDPWriteModel(orgID, id string) *OrgVKIDIDPWriteModel {
	return &OrgVKIDIDPWriteModel{
		VKIDIDPWriteModel{
			WriteModel: eventstore.WriteModel{
				AggregateID:   orgID,
				ResourceOwner: orgID,
			},
			ID: id,
		},
	}
}

func (wm *OrgVKIDIDPWriteModel) AppendEvents(events ...eventstore.Event) {
	for _, event := range events {
		switch e := event.(type) {
		case *org.VKIDIDPAddedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.VKIDIDPAddedEvent)
		case *org.VKIDIDPChangedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.VKIDIDPChangedEvent)
		case *org.IDPRemovedEvent:
			wm.VKIDIDPWriteModel.AppendEvents(&e.RemovedEvent)
		}
	}
}

func (wm *OrgVKIDIDPWriteModel) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		ResourceOwner(wm.ResourceOwner).
		AddQuery().
		AggregateTypes(org.AggregateType).
		AggregateIDs(wm.AggregateID).
		EventTypes(
			org.VKIDIDPAddedEventType,
			org.VKIDIDPChangedEventType,
			org.IDPRemovedEventType,
		).
		EventData(map[string]interface{}{"id": wm.ID}).
		Builder()
}

// NewChangedEvent returns nil if there is nothing to change.
func (wm *OrgVKIDIDPWriteModel) NewChangedEvent(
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
) (*org.VKIDIDPChangedEvent, error) {
	changes, err := wm.NewChanges(name, clientID, serviceTokenString, removeServiceToken, secretCrypto, scopes, options)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return org.NewVKIDIDPChangedEvent(ctx, aggregate, id, changes)
}
