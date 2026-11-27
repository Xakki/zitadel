package projection

import (
	"encoding/json"
	"testing"

	"github.com/brianvoe/gofakeit/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/backend/v3/storage/database/repository"
	"github.com/zitadel/zitadel/internal/crypto"
	internal_domain "github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
)

// Runs the reducers of the fork identity providers against "zitadel.identity_providers"
// of the embedded database.
func TestExtIDPRelationalReducers(t *testing.T) {
	handler := &relationalTablesProjection{}
	rawTx, tx := getTransactions(t)
	t.Cleanup(func() {
		require.NoError(t, rawTx.Rollback())
	})
	ctx := t.Context()

	instanceID := gofakeit.UUID()
	orgID := gofakeit.UUID()
	require.NoError(t, repository.InstanceRepository().Create(ctx, tx, &domain.Instance{
		ID:           instanceID,
		Name:         "ext-idp-instance",
		DefaultOrgID: orgID,
	}))
	require.NoError(t, repository.OrganizationRepository().Create(ctx, tx, &domain.Organization{
		InstanceID: instanceID,
		ID:         orgID,
		Name:       "ext-idp-org",
		State:      domain.OrgStateActive,
	}))

	repo := repository.IDProviderRepository()
	get := func(t *testing.T, id string) *domain.IdentityProvider {
		t.Helper()
		stored, err := repo.Get(ctx, tx, database.WithCondition(repo.PrimaryKeyCondition(instanceID, id)))
		require.NoError(t, err)
		return stored
	}
	secret := func(value string) *crypto.CryptoValue {
		return &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "key", Crypted: []byte(value)}
	}
	options := idp.Options{
		IsCreationAllowed:   true,
		IsAutoCreation:      true,
		AutoLinkingOption:   internal_domain.AutoLinkingOptionEmail,
		AssumeEmailVerified: true,
	}
	no, yes := false, true
	optionChanges := idp.OptionChanges{IsCreationAllowed: &no, IsLinkingAllowed: &yes}

	instanceAgg := &instance.NewAggregate(instanceID).Aggregate
	orgAgg := &org.NewAggregate(orgID).Aggregate
	orgAgg.InstanceID = instanceID

	// events of both aggregate types, as the commands of both push them
	type aggregateEvents struct {
		name          string
		orgID         *string
		oauthAdded    func(id string) eventstore.Event
		migrated      func(id string) eventstore.Event
		yandexAdded   func(id string) eventstore.Event
		yandexChanged func(t *testing.T, id string, changes []idp.YandexIDPChanges) eventstore.Event
		vkidAdded     func(id string, serviceToken *crypto.CryptoValue) eventstore.Event
		vkidChanged   func(t *testing.T, id string, changes []idp.VKIDIDPChanges) eventstore.Event
		removed       func(id string) eventstore.Event
	}
	for _, events := range []aggregateEvents{
		{
			name: "instance",
			oauthAdded: func(id string) eventstore.Event {
				return instance.NewOAuthIDPAddedEvent(ctx, instanceAgg, id, "OAuth instance", "client", secret("s1"),
					"https://oauth.yandex.ru/authorize", "https://oauth.yandex.ru/token", "https://login.yandex.ru/info", "id",
					[]string{"login:email"}, false, idp.Options{IsLinkingAllowed: true})
			},
			migrated: func(id string) eventstore.Event {
				return instance.NewOAuthIDPMigratedYandexEvent(ctx, instanceAgg, id, "migrated instance", "client", secret("s1"), []string{"login:email"}, options)
			},
			yandexAdded: func(id string) eventstore.Event {
				return instance.NewYandexIDPAddedEvent(ctx, instanceAgg, id, "Yandex instance", "client", secret("s1"), []string{"login:email"}, options)
			},
			yandexChanged: func(t *testing.T, id string, changes []idp.YandexIDPChanges) eventstore.Event {
				event, err := instance.NewYandexIDPChangedEvent(ctx, instanceAgg, id, changes)
				require.NoError(t, err)
				return event
			},
			vkidAdded: func(id string, serviceToken *crypto.CryptoValue) eventstore.Event {
				return instance.NewVKIDIDPAddedEvent(ctx, instanceAgg, id, "VK ID instance", "client", serviceToken, []string{"email"}, options)
			},
			vkidChanged: func(t *testing.T, id string, changes []idp.VKIDIDPChanges) eventstore.Event {
				event, err := instance.NewVKIDIDPChangedEvent(ctx, instanceAgg, id, changes)
				require.NoError(t, err)
				return event
			},
			removed: func(id string) eventstore.Event {
				return instance.NewIDPRemovedEvent(ctx, instanceAgg, id)
			},
		},
		{
			name:  "org",
			orgID: &orgID,
			oauthAdded: func(id string) eventstore.Event {
				return org.NewOAuthIDPAddedEvent(ctx, orgAgg, id, "OAuth org", "client", secret("s1"),
					"https://oauth.yandex.ru/authorize", "https://oauth.yandex.ru/token", "https://login.yandex.ru/info", "id",
					[]string{"login:email"}, false, idp.Options{IsLinkingAllowed: true})
			},
			migrated: func(id string) eventstore.Event {
				return org.NewOAuthIDPMigratedYandexEvent(ctx, orgAgg, id, "migrated org", "client", secret("s1"), []string{"login:email"}, options)
			},
			yandexAdded: func(id string) eventstore.Event {
				return org.NewYandexIDPAddedEvent(ctx, orgAgg, id, "Yandex org", "client", secret("s1"), []string{"login:email"}, options)
			},
			yandexChanged: func(t *testing.T, id string, changes []idp.YandexIDPChanges) eventstore.Event {
				event, err := org.NewYandexIDPChangedEvent(ctx, orgAgg, id, changes)
				require.NoError(t, err)
				return event
			},
			vkidAdded: func(id string, serviceToken *crypto.CryptoValue) eventstore.Event {
				return org.NewVKIDIDPAddedEvent(ctx, orgAgg, id, "VK ID org", "client", serviceToken, []string{"email"}, options)
			},
			vkidChanged: func(t *testing.T, id string, changes []idp.VKIDIDPChanges) eventstore.Event {
				event, err := org.NewVKIDIDPChangedEvent(ctx, orgAgg, id, changes)
				require.NoError(t, err)
				return event
			},
			removed: func(id string) eventstore.Event {
				return org.NewIDPRemovedEvent(ctx, orgAgg, id)
			},
		},
	} {
		t.Run(events.name+" yandex", func(t *testing.T) {
			id := gofakeit.UUID()
			require.True(t, callReduce(t, rawTx, handler, events.yandexAdded(id)))

			stored := get(t, id)
			assert.Equal(t, events.orgID, stored.OrgID)
			require.NotNil(t, stored.Type)
			assert.Equal(t, domain.IDPTypeYandex, *stored.Type)
			assert.Equal(t, domain.IDPStateActive, stored.State)
			assert.True(t, stored.AllowCreation)
			assert.True(t, stored.AllowAutoCreation)
			assert.False(t, stored.AllowLinking)
			require.NotNil(t, stored.AutoLinkingField)
			assert.Equal(t, domain.IDPAutoLinkingFieldEmail, *stored.AutoLinkingField)
			assertPayload(t, stored, domain.Yandex{ClientID: "client", ClientSecret: secret("s1"), Scopes: []string{"login:email"}})

			// only the name and options: the payload is kept
			require.True(t, callReduce(t, rawTx, handler, events.yandexChanged(t, id, []idp.YandexIDPChanges{
				idp.ChangeYandexName(events.name + " renamed yandex"),
				idp.ChangeYandexOptions(optionChanges),
			})))
			stored = get(t, id)
			assert.Equal(t, events.name+" renamed yandex", stored.Name)
			assert.False(t, stored.AllowCreation)
			assert.True(t, stored.AllowLinking)
			assertPayload(t, stored, domain.Yandex{ClientID: "client", ClientSecret: secret("s1"), Scopes: []string{"login:email"}})

			require.True(t, callReduce(t, rawTx, handler, events.yandexChanged(t, id, []idp.YandexIDPChanges{
				idp.ChangeYandexClientID("client-2"),
				idp.ChangeYandexClientSecret(secret("s2")),
				idp.ChangeYandexScopes([]string{"login:info"}),
			})))
			assertPayload(t, get(t, id), domain.Yandex{ClientID: "client-2", ClientSecret: secret("s2"), Scopes: []string{"login:info"}})

			require.True(t, callReduce(t, rawTx, handler, events.removed(id)))
			_, err := repo.Get(ctx, tx, database.WithCondition(repo.PrimaryKeyCondition(instanceID, id)))
			assert.ErrorIs(t, err, new(database.NoRowFoundError))
		})

		t.Run(events.name+" migration of a generic OAuth provider", func(t *testing.T) {
			id := gofakeit.UUID()
			require.True(t, callReduce(t, rawTx, handler, events.oauthAdded(id)))
			before := get(t, id)
			require.NotNil(t, before.Type)
			assert.Equal(t, domain.IDPTypeOAuth, *before.Type)

			require.True(t, callReduce(t, rawTx, handler, events.migrated(id)))
			stored := get(t, id)
			assert.Equal(t, events.orgID, stored.OrgID)
			require.NotNil(t, stored.Type)
			assert.Equal(t, domain.IDPTypeYandex, *stored.Type)
			assert.Equal(t, "migrated "+events.name, stored.Name)
			assert.Equal(t, before.CreatedAt, stored.CreatedAt)
			assert.True(t, stored.AllowCreation)
			assert.True(t, stored.AllowAutoCreation)
			assert.False(t, stored.AllowLinking)
			require.NotNil(t, stored.AutoLinkingField)
			assert.Equal(t, domain.IDPAutoLinkingFieldEmail, *stored.AutoLinkingField)
			assertPayload(t, stored, domain.Yandex{ClientID: "client", ClientSecret: secret("s1"), Scopes: []string{"login:email"}})

			// the changes of a Yandex ID provider apply to the migrated one
			require.True(t, callReduce(t, rawTx, handler, events.yandexChanged(t, id, []idp.YandexIDPChanges{idp.ChangeYandexClientID("client-2")})))
			assertPayload(t, get(t, id), domain.Yandex{ClientID: "client-2", ClientSecret: secret("s1"), Scopes: []string{"login:email"}})

			// a provider which has no row stays without one
			missing := gofakeit.UUID()
			require.True(t, callReduce(t, rawTx, handler, events.migrated(missing)))
			_, err := repo.Get(ctx, tx, database.WithCondition(repo.PrimaryKeyCondition(instanceID, missing)))
			assert.ErrorIs(t, err, new(database.NoRowFoundError))
			require.True(t, callReduce(t, rawTx, handler, events.removed(id)))
		})

		t.Run(events.name+" vkid", func(t *testing.T) {
			id := gofakeit.UUID()
			require.True(t, callReduce(t, rawTx, handler, events.vkidAdded(id, secret("t1"))))

			stored := get(t, id)
			assert.Equal(t, events.orgID, stored.OrgID)
			require.NotNil(t, stored.Type)
			assert.Equal(t, domain.IDPTypeVKID, *stored.Type)
			assertPayload(t, stored, domain.VKID{ClientID: "client", ServiceToken: secret("t1"), Scopes: []string{"email"}})

			require.True(t, callReduce(t, rawTx, handler, events.vkidChanged(t, id, []idp.VKIDIDPChanges{
				idp.ChangeVKIDName(events.name + " renamed vkid"),
				idp.ChangeVKIDRemoveServiceToken(),
				idp.ChangeVKIDClientID("client-2"),
			})))
			stored = get(t, id)
			assert.Equal(t, events.name+" renamed vkid", stored.Name)
			assert.NotContains(t, string(stored.Payload), "serviceToken")
			assertPayload(t, stored, domain.VKID{ClientID: "client-2", Scopes: []string{"email"}})

			require.True(t, callReduce(t, rawTx, handler, events.vkidChanged(t, id, []idp.VKIDIDPChanges{
				idp.ChangeVKIDServiceToken(secret("t2")),
				idp.ChangeVKIDScopes([]string{"phone"}),
			})))
			assertPayload(t, get(t, id), domain.VKID{ClientID: "client-2", ServiceToken: secret("t2"), Scopes: []string{"phone"}})

			require.True(t, callReduce(t, rawTx, handler, events.removed(id)))
			_, err := repo.Get(ctx, tx, database.WithCondition(repo.PrimaryKeyCondition(instanceID, id)))
			assert.ErrorIs(t, err, new(database.NoRowFoundError))
		})
	}

	t.Run("change of a provider of another type fails", func(t *testing.T) {
		id := gofakeit.UUID()
		require.True(t, callReduce(t, rawTx, handler, instance.NewYandexIDPAddedEvent(ctx, instanceAgg, id, "other type", "client", secret("s1"), nil, options)))
		event, err := instance.NewVKIDIDPChangedEvent(ctx, instanceAgg, id, []idp.VKIDIDPChanges{idp.ChangeVKIDClientID("client-2")})
		require.NoError(t, err)
		statement, err := handler.reduceVKIDIDPChanged(event)
		require.NoError(t, err)

		err = statement.Execute(ctx, rawTx, "")
		assert.ErrorContains(t, err, "yandex")
		assertPayload(t, get(t, id), domain.Yandex{ClientID: "client", ClientSecret: secret("s1")})
	})
}

func assertPayload[T domain.Yandex | domain.VKID](t *testing.T, stored *domain.IdentityProvider, want T) {
	t.Helper()
	var got T
	require.NoError(t, json.Unmarshal(stored.Payload, &got))
	assert.Equal(t, want, got)
}
