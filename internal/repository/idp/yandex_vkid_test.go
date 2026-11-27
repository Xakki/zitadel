package idp_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/repository"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
)

// The event types and JSON keys are persisted in the event store, so these expectations must never change.

func TestYandexVKIDEventTypes(t *testing.T) {
	for want, got := range map[string]eventstore.EventType{
		"instance.idp.ext.yandex.added":   instance.YandexIDPAddedEventType,
		"instance.idp.ext.yandex.changed": instance.YandexIDPChangedEventType,
		"instance.idp.ext.vkid.added":     instance.VKIDIDPAddedEventType,
		"instance.idp.ext.vkid.changed":   instance.VKIDIDPChangedEventType,
		"org.idp.ext.yandex.added":        org.YandexIDPAddedEventType,
		"org.idp.ext.yandex.changed":      org.YandexIDPChangedEventType,
		"org.idp.ext.vkid.added":          org.VKIDIDPAddedEventType,
		"org.idp.ext.vkid.changed":        org.VKIDIDPChangedEventType,
	} {
		assert.Equal(t, eventstore.EventType(want), got)
	}
}

func TestYandexVKIDEventPayloads(t *testing.T) {
	secret := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("x")}
	const secretJSON = `{"CryptoType":0,"Algorithm":"enc","KeyID":"id","Crypted":"eA=="}`
	options := idp.Options{AssumeEmailVerified: true, AutoLinkingOption: domain.AutoLinkingOptionEmail}
	assumed := true

	tests := []struct {
		name   string
		event  eventstore.Command
		mapper func(eventstore.Event) (eventstore.Event, error)
		want   string
	}{
		{
			name:   "yandex added",
			event:  &idp.YandexIDPAddedEvent{ID: "id1", Name: "Yandex", ClientID: "client", ClientSecret: secret, Scopes: []string{"login:email"}, Options: options},
			mapper: idp.YandexIDPAddedEventMapper,
			want:   `{"id":"id1","name":"Yandex","clientId":"client","clientSecret":` + secretJSON + `,"scopes":["login:email"],"autoLinkingOption":2,"assumeEmailVerified":true}`,
		},
		{
			name: "yandex changed",
			event: func() eventstore.Command {
				event, err := idp.NewYandexIDPChangedEvent(&eventstore.BaseEvent{}, "id1", []idp.YandexIDPChanges{
					idp.ChangeYandexName("name"),
					idp.ChangeYandexClientID("client"),
					idp.ChangeYandexClientSecret(secret),
					idp.ChangeYandexScopes([]string{"login:email"}),
					idp.ChangeYandexOptions(idp.OptionChanges{AssumeEmailVerified: &assumed}),
				})
				require.NoError(t, err)
				return event
			}(),
			mapper: idp.YandexIDPChangedEventMapper,
			want:   `{"id":"id1","name":"name","clientId":"client","clientSecret":` + secretJSON + `,"scopes":["login:email"],"assumeEmailVerified":true}`,
		},
		{
			name:   "vkid added, public application",
			event:  &idp.VKIDIDPAddedEvent{ID: "id1", Name: "VK ID", ClientID: "client", Scopes: []string{"email"}},
			mapper: idp.VKIDIDPAddedEventMapper,
			want:   `{"id":"id1","name":"VK ID","clientId":"client","scopes":["email"]}`,
		},
		{
			name:   "vkid added, confidential application",
			event:  &idp.VKIDIDPAddedEvent{ID: "id1", ClientID: "client", ServiceToken: secret},
			mapper: idp.VKIDIDPAddedEventMapper,
			want:   `{"id":"id1","clientId":"client","serviceToken":` + secretJSON + `}`,
		},
		{
			name: "vkid changed",
			event: func() eventstore.Command {
				event, err := idp.NewVKIDIDPChangedEvent(&eventstore.BaseEvent{}, "id1", []idp.VKIDIDPChanges{
					idp.ChangeVKIDName("name"),
					idp.ChangeVKIDClientID("client"),
					idp.ChangeVKIDServiceToken(secret),
					idp.ChangeVKIDScopes([]string{"email"}),
					idp.ChangeVKIDOptions(idp.OptionChanges{AssumeEmailVerified: &assumed}),
				})
				require.NoError(t, err)
				return event
			}(),
			mapper: idp.VKIDIDPChangedEventMapper,
			want:   `{"id":"id1","name":"name","clientId":"client","serviceToken":` + secretJSON + `,"scopes":["email"],"assumeEmailVerified":true}`,
		},
		{
			name: "vkid service token removed",
			event: func() eventstore.Command {
				event, err := idp.NewVKIDIDPChangedEvent(&eventstore.BaseEvent{}, "id1", []idp.VKIDIDPChanges{idp.ChangeVKIDRemoveServiceToken()})
				require.NoError(t, err)
				return event
			}(),
			mapper: idp.VKIDIDPChangedEventMapper,
			want:   `{"id":"id1","removeServiceToken":true}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := json.Marshal(tt.event.Payload())
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(payload))

			mapped, err := tt.mapper(&repository.Event{Data: payload})
			require.NoError(t, err)
			remarshalled, err := json.Marshal(mapped.(eventstore.Command).Payload())
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(remarshalled))
		})
	}
}

func TestYandexVKIDChangedEventWithoutChanges(t *testing.T) {
	_, err := idp.NewYandexIDPChangedEvent(&eventstore.BaseEvent{}, "id1", nil)
	assert.Error(t, err)
	_, err = idp.NewVKIDIDPChangedEvent(&eventstore.BaseEvent{}, "id1", nil)
	assert.Error(t, err)
}
