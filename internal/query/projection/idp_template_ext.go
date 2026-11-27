package projection

import (
	"slices"

	v3_domain "github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Projection of the fork identity providers.
//
// All of them share one sub table of [IDPTemplateTable]. It stores the type specific settings in one JSONB
// column, while the type itself is the one of the main row. The JSON keys of the column are the ones of the
// payloads [v3_domain.Yandex] and [v3_domain.VKID]. Secrets are stored encrypted, as in the events.
//
// A provider is removed by the generic removal reducers, which delete the main row. The foreign key of the
// sub table cascades the deletion.
//
// The table is added to the Init check of [idpTemplateProjection] without a setup step and without a new
// table version, so existing rows and the position of the projection are kept. The Init checks only run
// during "zitadel setup", and only if the build version differs from the one of the previous run.
const (
	IDPTemplateExtSuffix = "ext"
	IDPTemplateExtTable  = IDPTemplateTable + "_" + IDPTemplateExtSuffix

	IDPTemplateExtIDCol         = "idp_id"
	IDPTemplateExtInstanceIDCol = "instance_id"
	IDPTemplateExtConfigCol     = "config"
)

// extConfigServiceTokenKey is the JSON key of [v3_domain.VKID.ServiceToken].
const extConfigServiceTokenKey = "serviceToken"

// extConfigPatch holds the keys of a stored config which a change event sets. Unset keys keep their value.
// Like in the events, an empty list of scopes does not change the scopes.
type extConfigPatch struct {
	ClientID     *string             `json:"clientId,omitempty"`
	ClientSecret *crypto.CryptoValue `json:"clientSecret,omitempty"`
	ServiceToken *crypto.CryptoValue `json:"serviceToken,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
}

func (p extConfigPatch) isZero() bool {
	return p.ClientID == nil && p.ClientSecret == nil && p.ServiceToken == nil && len(p.Scopes) == 0
}

func extIDPTemplateTable() *handler.SuffixedTable {
	return handler.NewSuffixedTable([]*handler.InitColumn{
		handler.NewColumn(IDPTemplateExtIDCol, handler.ColumnTypeText),
		handler.NewColumn(IDPTemplateExtInstanceIDCol, handler.ColumnTypeText),
		handler.NewColumn(IDPTemplateExtConfigCol, handler.ColumnTypeJSONB),
	},
		handler.NewPrimaryKey(IDPTemplateExtInstanceIDCol, IDPTemplateExtIDCol),
		IDPTemplateExtSuffix,
		handler.WithForeignKey(handler.NewForeignKeyOfPublicKeys()),
	)
}

func (p *idpTemplateProjection) extReducers() []handler.AggregateReducer {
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

// appendExtReducers adds the event reducers of ext to the entry of the same aggregate type in reducers.
func appendExtReducers(reducers, ext []handler.AggregateReducer) []handler.AggregateReducer {
	for _, extReducer := range ext {
		i := slices.IndexFunc(reducers, func(r handler.AggregateReducer) bool {
			return r.Aggregate == extReducer.Aggregate
		})
		if i < 0 {
			reducers = append(reducers, extReducer)
			continue
		}
		reducers[i].EventReducers = append(reducers[i].EventReducers, extReducer.EventReducers...)
	}
	return reducers
}

func (p *idpTemplateProjection) reduceYandexIDPAdded(event eventstore.Event) (*handler.Statement, error) {
	var idpEvent idp.YandexIDPAddedEvent
	var idpOwnerType domain.IdentityProviderType
	switch e := event.(type) {
	case *instance.YandexIDPAddedEvent:
		idpEvent = e.YandexIDPAddedEvent
		idpOwnerType = domain.IdentityProviderTypeSystem
	case *org.YandexIDPAddedEvent:
		idpEvent = e.YandexIDPAddedEvent
		idpOwnerType = domain.IdentityProviderTypeOrg
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Pa4yQ8", "reduce.wrong.event.type %v", []eventstore.EventType{instance.YandexIDPAddedEventType, org.YandexIDPAddedEventType})
	}

	return reduceExtIDPAdded(&idpEvent, idpOwnerType, domain.IDPTypeYandex, idpEvent.ID, idpEvent.Name, idpEvent.Options,
		v3_domain.Yandex{
			ClientID:          idpEvent.ClientID,
			ClientSecret:      idpEvent.ClientSecret,
			Scopes:            idpEvent.Scopes,
			LegacyIDAttribute: idpEvent.LegacyIDAttribute,
		},
	), nil
}

func (p *idpTemplateProjection) reduceVKIDIDPAdded(event eventstore.Event) (*handler.Statement, error) {
	var idpEvent idp.VKIDIDPAddedEvent
	var idpOwnerType domain.IdentityProviderType
	switch e := event.(type) {
	case *instance.VKIDIDPAddedEvent:
		idpEvent = e.VKIDIDPAddedEvent
		idpOwnerType = domain.IdentityProviderTypeSystem
	case *org.VKIDIDPAddedEvent:
		idpEvent = e.VKIDIDPAddedEvent
		idpOwnerType = domain.IdentityProviderTypeOrg
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Pa7vK3", "reduce.wrong.event.type %v", []eventstore.EventType{instance.VKIDIDPAddedEventType, org.VKIDIDPAddedEventType})
	}

	return reduceExtIDPAdded(&idpEvent, idpOwnerType, domain.IDPTypeVKID, idpEvent.ID, idpEvent.Name, idpEvent.Options,
		v3_domain.VKID{
			ClientID:     idpEvent.ClientID,
			ServiceToken: idpEvent.ServiceToken,
			Scopes:       idpEvent.Scopes,
		},
	), nil
}

// reduceOAuthIDPMigratedYandex turns the row of a generic OAuth provider into a Yandex ID one:
// the main row keeps its ID, creation date, owner and state, the sub table row of the generic provider
// is replaced by one of the shared sub table. The icon of the generic provider is removed,
// as the Yandex ID provider has none.
func (p *idpTemplateProjection) reduceOAuthIDPMigratedYandex(event eventstore.Event) (*handler.Statement, error) {
	var idpEvent idp.OAuthIDPMigratedYandexEvent
	switch e := event.(type) {
	case *instance.OAuthIDPMigratedYandexEvent:
		idpEvent = e.OAuthIDPMigratedYandexEvent
	case *org.OAuthIDPMigratedYandexEvent:
		idpEvent = e.OAuthIDPMigratedYandexEvent
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Pm3xT5", "reduce.wrong.event.type %v", []eventstore.EventType{instance.OAuthIDPMigratedYandexEventType, org.OAuthIDPMigratedYandexEventType})
	}

	return handler.NewMultiStatement(
		&idpEvent,
		handler.AddUpdateStatement(
			[]handler.Column{
				handler.NewCol(IDPTemplateChangeDateCol, idpEvent.CreatedAt()),
				handler.NewCol(IDPTemplateSequenceCol, idpEvent.Sequence()),
				handler.NewCol(IDPTemplateNameCol, idpEvent.Name),
				handler.NewCol(IDPTemplateTypeCol, domain.IDPTypeYandex),
				handler.NewCol(IDPTemplateIsCreationAllowedCol, idpEvent.IsCreationAllowed),
				handler.NewCol(IDPTemplateIsLinkingAllowedCol, idpEvent.IsLinkingAllowed),
				handler.NewCol(IDPTemplateIsAutoCreationCol, idpEvent.IsAutoCreation),
				handler.NewCol(IDPTemplateIsAutoUpdateCol, idpEvent.IsAutoUpdate),
				handler.NewCol(IDPTemplateAutoLinkingCol, idpEvent.AutoLinkingOption),
				handler.NewCol(IDPTemplateAssumeEmailVerifiedCol, idpEvent.AssumeEmailVerified),
				handler.NewCol(IDPTemplateIconCol, idpIcon("")),
			},
			[]handler.Condition{
				handler.NewCond(IDPTemplateIDCol, idpEvent.ID),
				handler.NewCond(IDPTemplateInstanceIDCol, idpEvent.Aggregate().InstanceID),
			},
		),
		handler.AddDeleteStatement(
			[]handler.Condition{
				handler.NewCond(OAuthIDCol, idpEvent.ID),
				handler.NewCond(OAuthInstanceIDCol, idpEvent.Aggregate().InstanceID),
			},
			handler.WithTableSuffix(IDPTemplateOAuthSuffix),
		),
		handler.AddCreateStatement(
			[]handler.Column{
				handler.NewCol(IDPTemplateExtIDCol, idpEvent.ID),
				handler.NewCol(IDPTemplateExtInstanceIDCol, idpEvent.Aggregate().InstanceID),
				handler.NewJSONCol(IDPTemplateExtConfigCol, v3_domain.Yandex{
					ClientID:          idpEvent.ClientID,
					ClientSecret:      idpEvent.ClientSecret,
					Scopes:            idpEvent.Scopes,
					LegacyIDAttribute: idpEvent.LegacyIDAttribute,
				}),
			},
			handler.WithTableSuffix(IDPTemplateExtSuffix),
		),
	), nil
}

// reduceExtIDPAdded creates the main row and the row of the shared sub table.
func reduceExtIDPAdded(
	event eventstore.Event,
	ownerType domain.IdentityProviderType,
	idpType domain.IDPType,
	id,
	name string,
	options idp.Options,
	config any,
) *handler.Statement {
	return handler.NewMultiStatement(
		event,
		handler.AddCreateStatement(
			[]handler.Column{
				handler.NewCol(IDPTemplateIDCol, id),
				handler.NewCol(IDPTemplateCreationDateCol, event.CreatedAt()),
				handler.NewCol(IDPTemplateChangeDateCol, event.CreatedAt()),
				handler.NewCol(IDPTemplateSequenceCol, event.Sequence()),
				handler.NewCol(IDPTemplateResourceOwnerCol, event.Aggregate().ResourceOwner),
				handler.NewCol(IDPTemplateInstanceIDCol, event.Aggregate().InstanceID),
				handler.NewCol(IDPTemplateStateCol, domain.IDPStateActive),
				handler.NewCol(IDPTemplateNameCol, name),
				handler.NewCol(IDPTemplateOwnerTypeCol, ownerType),
				handler.NewCol(IDPTemplateTypeCol, idpType),
				handler.NewCol(IDPTemplateIsCreationAllowedCol, options.IsCreationAllowed),
				handler.NewCol(IDPTemplateIsLinkingAllowedCol, options.IsLinkingAllowed),
				handler.NewCol(IDPTemplateIsAutoCreationCol, options.IsAutoCreation),
				handler.NewCol(IDPTemplateIsAutoUpdateCol, options.IsAutoUpdate),
				handler.NewCol(IDPTemplateAutoLinkingCol, options.AutoLinkingOption),
				handler.NewCol(IDPTemplateAssumeEmailVerifiedCol, options.AssumeEmailVerified),
			},
		),
		handler.AddCreateStatement(
			[]handler.Column{
				handler.NewCol(IDPTemplateExtIDCol, id),
				handler.NewCol(IDPTemplateExtInstanceIDCol, event.Aggregate().InstanceID),
				handler.NewJSONCol(IDPTemplateExtConfigCol, config),
			},
			handler.WithTableSuffix(IDPTemplateExtSuffix),
		),
	)
}

func (p *idpTemplateProjection) reduceYandexIDPChanged(event eventstore.Event) (*handler.Statement, error) {
	var idpEvent idp.YandexIDPChangedEvent
	switch e := event.(type) {
	case *instance.YandexIDPChangedEvent:
		idpEvent = e.YandexIDPChangedEvent
	case *org.YandexIDPChangedEvent:
		idpEvent = e.YandexIDPChangedEvent
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Pc2mH6", "reduce.wrong.event.type %v", []eventstore.EventType{instance.YandexIDPChangedEventType, org.YandexIDPChangedEventType})
	}

	return reduceExtIDPChanged(&idpEvent, idpEvent.ID, idpEvent.Name, idpEvent.OptionChanges,
		extConfigPatch{
			ClientID:     idpEvent.ClientID,
			ClientSecret: idpEvent.ClientSecret,
			Scopes:       idpEvent.Scopes,
		},
		false,
	), nil
}

func (p *idpTemplateProjection) reduceVKIDIDPChanged(event eventstore.Event) (*handler.Statement, error) {
	var idpEvent idp.VKIDIDPChangedEvent
	switch e := event.(type) {
	case *instance.VKIDIDPChangedEvent:
		idpEvent = e.VKIDIDPChangedEvent
	case *org.VKIDIDPChangedEvent:
		idpEvent = e.VKIDIDPChangedEvent
	default:
		return nil, zerrors.ThrowInvalidArgumentf(nil, "EXTIDP-Pc9tN4", "reduce.wrong.event.type %v", []eventstore.EventType{instance.VKIDIDPChangedEventType, org.VKIDIDPChangedEventType})
	}

	return reduceExtIDPChanged(&idpEvent, idpEvent.ID, idpEvent.Name, idpEvent.OptionChanges,
		extConfigPatch{
			ClientID:     idpEvent.ClientID,
			ServiceToken: idpEvent.ServiceToken,
			Scopes:       idpEvent.Scopes,
		},
		idpEvent.RemoveServiceToken,
	), nil
}

// reduceExtIDPChanged updates the main row and, if the config changed, the row of the shared sub table.
func reduceExtIDPChanged(
	event eventstore.Event,
	id string,
	name *string,
	optionChanges idp.OptionChanges,
	patch extConfigPatch,
	removeServiceToken bool,
) *handler.Statement {
	ops := make([]func(eventstore.Event) handler.Exec, 0, 2)
	ops = append(ops,
		handler.AddUpdateStatement(
			reduceIDPChangedTemplateColumns(name, event.CreatedAt(), event.Sequence(), optionChanges),
			[]handler.Condition{
				handler.NewCond(IDPTemplateIDCol, id),
				handler.NewCond(IDPTemplateInstanceIDCol, event.Aggregate().InstanceID),
			},
		),
	)
	if configCol, changed := extConfigChangedColumn(patch, removeServiceToken); changed {
		ops = append(ops,
			handler.AddUpdateStatement(
				[]handler.Column{configCol},
				[]handler.Condition{
					handler.NewCond(IDPTemplateExtIDCol, id),
					handler.NewCond(IDPTemplateExtInstanceIDCol, event.Aggregate().InstanceID),
				},
				handler.WithTableSuffix(IDPTemplateExtSuffix),
			),
		)
	}
	return handler.NewMultiStatement(event, ops...)
}

// extConfigChangedColumn changes the stored config in place, so that unchanged keys keep their value:
// a removed service token is deleted first, then the patch is merged into the config.
// It returns false if the config does not change.
func extConfigChangedColumn(patch extConfigPatch, removeServiceToken bool) (handler.Column, bool) {
	// the key is a constant of this package, never input of a user
	const withoutServiceToken = IDPTemplateExtConfigCol + " - '" + extConfigServiceTokenKey + "'"

	if patch.isZero() {
		if !removeServiceToken {
			return handler.Column{}, false
		}
		return handler.NewCopyCol(IDPTemplateExtConfigCol, withoutServiceToken), true
	}

	current := IDPTemplateExtConfigCol
	if removeServiceToken {
		current = "(" + withoutServiceToken + ")"
	}
	column := handler.NewJSONCol(IDPTemplateExtConfigCol, patch)
	column.ParameterOpt = func(placeholder string) string {
		return current + " || " + placeholder + "::JSONB"
	}
	return column, true
}
