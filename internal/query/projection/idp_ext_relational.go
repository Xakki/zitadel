package projection

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/muhlemmer/gu"

	"github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
	v3_sql "github.com/zitadel/zitadel/backend/v3/storage/database/dialect/sql"
	"github.com/zitadel/zitadel/backend/v3/storage/database/repository"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Relational projection of the fork identity providers into "zitadel.identity_providers".
// They are removed by [relationalTablesProjection.reduceIDPRemoved].

func (p *relationalTablesProjection) extReducers() []handler.AggregateReducer {
	return []handler.AggregateReducer{
		{
			Aggregate: instance.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  instance.YandexIDPAddedEventType,
					Reduce: p.reduceYandexIDPAdded,
				},
				{
					Event:  instance.YandexIDPChangedEventType,
					Reduce: p.reduceYandexIDPChanged,
				},
				{
					Event:  instance.VKIDIDPAddedEventType,
					Reduce: p.reduceVKIDIDPAdded,
				},
				{
					Event:  instance.VKIDIDPChangedEventType,
					Reduce: p.reduceVKIDIDPChanged,
				},
				{
					Event:  instance.OAuthIDPMigratedYandexEventType,
					Reduce: p.reduceOAuthIDPMigratedYandex,
				},
			},
		},
		{
			Aggregate: org.AggregateType,
			EventReducers: []handler.EventReducer{
				{
					Event:  org.YandexIDPAddedEventType,
					Reduce: p.reduceYandexIDPAdded,
				},
				{
					Event:  org.YandexIDPChangedEventType,
					Reduce: p.reduceYandexIDPChanged,
				},
				{
					Event:  org.VKIDIDPAddedEventType,
					Reduce: p.reduceVKIDIDPAdded,
				},
				{
					Event:  org.VKIDIDPChangedEventType,
					Reduce: p.reduceVKIDIDPChanged,
				},
				{
					Event:  org.OAuthIDPMigratedYandexEventType,
					Reduce: p.reduceOAuthIDPMigratedYandex,
				},
			},
		},
	}
}

func (p *relationalTablesProjection) reduceYandexIDPAdded(event eventstore.Event) (*handler.Statement, error) {
	var orgID *string
	var idpEvent idp.YandexIDPAddedEvent
	switch e := event.(type) {
	case *instance.YandexIDPAddedEvent:
		idpEvent = e.YandexIDPAddedEvent
	case *org.YandexIDPAddedEvent:
		idpEvent = e.YandexIDPAddedEvent
		orgID = gu.Ptr(idpEvent.Aggregate().ResourceOwner)
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Ra5hW2", "reduce.wrong.event.type %v", []eventstore.EventType{instance.YandexIDPAddedEventType, org.YandexIDPAddedEventType})
	}

	return reduceExtIDPRelationalAdded(&idpEvent, orgID, domain.IDPTypeYandex, idpEvent.ID, idpEvent.Name, idpEvent.Options,
		domain.Yandex{
			ClientID:          idpEvent.ClientID,
			ClientSecret:      idpEvent.ClientSecret,
			Scopes:            idpEvent.Scopes,
			LegacyIDAttribute: idpEvent.LegacyIDAttribute,
		},
	)
}

func (p *relationalTablesProjection) reduceVKIDIDPAdded(event eventstore.Event) (*handler.Statement, error) {
	var orgID *string
	var idpEvent idp.VKIDIDPAddedEvent
	switch e := event.(type) {
	case *instance.VKIDIDPAddedEvent:
		idpEvent = e.VKIDIDPAddedEvent
	case *org.VKIDIDPAddedEvent:
		idpEvent = e.VKIDIDPAddedEvent
		orgID = gu.Ptr(idpEvent.Aggregate().ResourceOwner)
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Ra8cJ5", "reduce.wrong.event.type %v", []eventstore.EventType{instance.VKIDIDPAddedEventType, org.VKIDIDPAddedEventType})
	}

	return reduceExtIDPRelationalAdded(&idpEvent, orgID, domain.IDPTypeVKID, idpEvent.ID, idpEvent.Name, idpEvent.Options,
		domain.VKID{
			ClientID:     idpEvent.ClientID,
			ServiceToken: idpEvent.ServiceToken,
			Scopes:       idpEvent.Scopes,
		},
	)
}

// reduceOAuthIDPMigratedYandex changes the type and replaces the payload of the migrated provider.
// A provider without a row stays without one.
func (p *relationalTablesProjection) reduceOAuthIDPMigratedYandex(event eventstore.Event) (*handler.Statement, error) {
	var orgID *string
	var idpEvent idp.OAuthIDPMigratedYandexEvent
	switch e := event.(type) {
	case *instance.OAuthIDPMigratedYandexEvent:
		idpEvent = e.OAuthIDPMigratedYandexEvent
	case *org.OAuthIDPMigratedYandexEvent:
		idpEvent = e.OAuthIDPMigratedYandexEvent
		orgID = gu.Ptr(idpEvent.Aggregate().ResourceOwner)
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rm2cV8", "reduce.wrong.event.type %v", []eventstore.EventType{instance.OAuthIDPMigratedYandexEventType, org.OAuthIDPMigratedYandexEventType})
	}

	payloadJSON, err := json.Marshal(domain.Yandex{
		ClientID:          idpEvent.ClientID,
		ClientSecret:      idpEvent.ClientSecret,
		Scopes:            idpEvent.Scopes,
		LegacyIDAttribute: idpEvent.LegacyIDAttribute,
	})
	if err != nil {
		return nil, err
	}

	return handler.NewStatement(event, func(ctx context.Context, ex handler.Executer, _ string) error {
		tx, ok := ex.(*sql.Tx)
		if !ok {
			return zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rt5jN1", "reduce.wrong.db.pool %T", ex)
		}

		repo := repository.IDProviderRepository()
		changes := database.Changes{
			repo.SetName(idpEvent.Name),
			repo.SetType(domain.IDPTypeYandex),
			repo.SetAllowCreation(idpEvent.IsCreationAllowed),
			repo.SetAllowLinking(idpEvent.IsLinkingAllowed),
			repo.SetAllowAutoCreation(idpEvent.IsAutoCreation),
			repo.SetAllowAutoUpdate(idpEvent.IsAutoUpdate),
			repo.SetAutoLinkingField(mapAutoLinkingField(idpEvent.AutoLinkingOption)),
			repo.SetPayload(string(payloadJSON)),
			repo.SetUpdatedAt(gu.Ptr(event.CreatedAt())),
		}

		_, err := repo.Update(ctx, v3_sql.SQLTx(tx), idpScopedCondition(repo, idpEvent.Aggregate().InstanceID, idpEvent.ID, orgID), changes...)
		return err
	}), nil
}

func reduceExtIDPRelationalAdded(
	event eventstore.Event,
	orgID *string,
	idpType domain.IDPType,
	id,
	name string,
	options idp.Options,
	payload any,
) (*handler.Statement, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	return handler.NewStatement(event, func(ctx context.Context, ex handler.Executer, _ string) error {
		tx, ok := ex.(*sql.Tx)
		if !ok {
			return zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rt3kD7", "reduce.wrong.db.pool %T", ex)
		}

		repo := repository.IDProviderRepository()
		return repo.Create(ctx, v3_sql.SQLTx(tx), &domain.IdentityProvider{
			InstanceID:        event.Aggregate().InstanceID,
			OrgID:             orgID,
			ID:                id,
			State:             domain.IDPStateActive,
			Name:              name,
			Type:              gu.Ptr(idpType),
			AllowCreation:     options.IsCreationAllowed,
			AllowAutoCreation: options.IsAutoCreation,
			AllowAutoUpdate:   options.IsAutoUpdate,
			AllowLinking:      options.IsLinkingAllowed,
			AutoLinkingField:  mapAutoLinkingField(options.AutoLinkingOption),
			Payload:           payloadJSON,
			CreatedAt:         event.CreatedAt(),
			UpdatedAt:         event.CreatedAt(),
		})
	}), nil
}

func (p *relationalTablesProjection) reduceYandexIDPChanged(event eventstore.Event) (*handler.Statement, error) {
	var orgID *string
	var idpEvent idp.YandexIDPChangedEvent
	switch e := event.(type) {
	case *instance.YandexIDPChangedEvent:
		idpEvent = e.YandexIDPChangedEvent
	case *org.YandexIDPChangedEvent:
		idpEvent = e.YandexIDPChangedEvent
		orgID = gu.Ptr(idpEvent.Aggregate().ResourceOwner)
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rc6nB9", "reduce.wrong.event.type %v", []eventstore.EventType{instance.YandexIDPChangedEventType, org.YandexIDPChangedEventType})
	}

	return reduceExtIDPRelationalChanged(p, &idpEvent, orgID, domain.IDPTypeYandex, idpEvent.ID, idpEvent.Name, idpEvent.OptionChanges,
		func(payload *domain.Yandex) {
			if idpEvent.ClientID != nil {
				payload.ClientID = *idpEvent.ClientID
			}
			if idpEvent.ClientSecret != nil {
				payload.ClientSecret = idpEvent.ClientSecret
			}
			if len(idpEvent.Scopes) > 0 {
				payload.Scopes = idpEvent.Scopes
			}
		},
	), nil
}

func (p *relationalTablesProjection) reduceVKIDIDPChanged(event eventstore.Event) (*handler.Statement, error) {
	var orgID *string
	var idpEvent idp.VKIDIDPChangedEvent
	switch e := event.(type) {
	case *instance.VKIDIDPChangedEvent:
		idpEvent = e.VKIDIDPChangedEvent
	case *org.VKIDIDPChangedEvent:
		idpEvent = e.VKIDIDPChangedEvent
		orgID = gu.Ptr(idpEvent.Aggregate().ResourceOwner)
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rc4pF1", "reduce.wrong.event.type %v", []eventstore.EventType{instance.VKIDIDPChangedEventType, org.VKIDIDPChangedEventType})
	}

	return reduceExtIDPRelationalChanged(p, &idpEvent, orgID, domain.IDPTypeVKID, idpEvent.ID, idpEvent.Name, idpEvent.OptionChanges,
		func(payload *domain.VKID) {
			if idpEvent.ClientID != nil {
				payload.ClientID = *idpEvent.ClientID
			}
			if idpEvent.RemoveServiceToken {
				payload.ServiceToken = nil
			}
			if idpEvent.ServiceToken != nil {
				payload.ServiceToken = idpEvent.ServiceToken
			}
			if len(idpEvent.Scopes) > 0 {
				payload.Scopes = idpEvent.Scopes
			}
		},
	), nil
}

// reduceExtIDPRelationalChanged applies the changes to the stored payload of the provider.
// It fails if the stored provider is not of the type idpType.
func reduceExtIDPRelationalChanged[T domain.Yandex | domain.VKID](
	p *relationalTablesProjection,
	event eventstore.Event,
	orgID *string,
	idpType domain.IDPType,
	id string,
	name *string,
	optionChanges idp.OptionChanges,
	changePayload func(*T),
) *handler.Statement {
	return handler.NewStatement(event, func(ctx context.Context, ex handler.Executer, _ string) error {
		tx, ok := ex.(*sql.Tx)
		if !ok {
			return zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Rt8wM4", "reduce.wrong.db.pool %T", ex)
		}

		repo := repository.IDProviderRepository()
		condition := idpScopedCondition(repo, event.Aggregate().InstanceID, id, orgID)
		stored, err := repo.Get(ctx, v3_sql.SQLTx(tx), database.WithCondition(condition))
		if err != nil {
			return err
		}
		if gu.Value(stored.Type) != idpType {
			return domain.NewIDPWrongTypeError(idpType, gu.Value(stored.Type))
		}
		payload := new(T)
		if err = json.Unmarshal(stored.Payload, payload); err != nil {
			return err
		}
		changePayload(payload)
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			return err
		}

		changes := append(p.reduceIDPChangedTemplateColumns(repo, name, optionChanges),
			repo.SetPayload(string(payloadJSON)),
			repo.SetUpdatedAt(gu.Ptr(event.CreatedAt())),
		)
		_, err = repo.Update(ctx, v3_sql.SQLTx(tx), condition, changes...)
		return err
	})
}
