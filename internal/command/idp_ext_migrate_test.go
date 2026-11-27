package command

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// extMigrationSource are the settings of a generic OAuth provider which is migrated.
type extMigrationSource struct {
	name, clientID                       string
	secret                               *crypto.CryptoValue
	authorizationEndpoint, tokenEndpoint string
	userEndpoint, idAttribute            string
	scopes                               []string
	usePKCE                              bool
	options                              idp.Options
}

// extYandexSource is a generic OAuth provider which is used for Yandex ID.
func extYandexSource() extMigrationSource {
	return extMigrationSource{
		name:                  "Yandex generic",
		clientID:              "clientID",
		secret:                extSecret("secret"),
		authorizationEndpoint: "https://oauth.yandex.ru/authorize",
		tokenEndpoint:         "https://oauth.yandex.ru/token",
		userEndpoint:          "https://login.yandex.ru/info",
		idAttribute:           "id",
		scopes:                []string{"login:email", "login:info"},
		options: idp.Options{
			IsCreationAllowed: true,
			IsLinkingAllowed:  true,
			IsAutoCreation:    true,
			IsAutoUpdate:      true,
			AutoLinkingOption: domain.AutoLinkingOptionEmail,
		},
	}
}

// extMigrationLevel adds the events and the command of the migration to [extIDPLevel].
type extMigrationLevel struct {
	extIDPLevel

	notFoundID   string
	oauthAdded   func(source extMigrationSource) eventstore.Command
	oauthChanged func(changes ...idp.OAuthIDPChanges) eventstore.Command
	oidcAdded    eventstore.Command
	migrated     func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command
	migrate      func(c *Commands, id string, migration YandexProviderMigration) (*domain.ObjectDetails, error)
	updateOAuth  func(c *Commands, id string) (*domain.ObjectDetails, error)
}

func extInstanceMigrationLevel(instanceID string) extMigrationLevel {
	level := extInstanceLevel(instanceID)
	agg := &instance.NewAggregate(instanceID).Aggregate
	return extMigrationLevel{
		extIDPLevel: level,
		notFoundID:  "EXTIDP-Mi6nF2",
		oauthAdded: func(s extMigrationSource) eventstore.Command {
			return instance.NewOAuthIDPAddedEvent(context.Background(), agg, "id1", s.name, s.clientID, s.secret,
				s.authorizationEndpoint, s.tokenEndpoint, s.userEndpoint, s.idAttribute, s.scopes, s.usePKCE, s.options)
		},
		oauthChanged: func(changes ...idp.OAuthIDPChanges) eventstore.Command {
			event, err := instance.NewOAuthIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		oidcAdded: instance.NewOIDCIDPAddedEvent(context.Background(), agg, "id1", "OIDC", "https://issuer.example.com", "clientID",
			extSecret("secret"), []string{"openid"}, false, false, idp.Options{}),
		migrated: func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return instance.NewOAuthIDPMigratedYandexEvent(context.Background(), agg, "id1", name, clientID, secret, scopes, options)
		},
		migrate: func(c *Commands, id string, migration YandexProviderMigration) (*domain.ObjectDetails, error) {
			return c.MigrateInstanceGenericOAuthToYandexProvider(level.ctx, id, migration)
		},
		updateOAuth: func(c *Commands, id string) (*domain.ObjectDetails, error) {
			return c.UpdateInstanceGenericOAuthProvider(level.ctx, id, extGenericOAuthUpdate())
		},
	}
}

func extOrgMigrationLevel(orgID string) extMigrationLevel {
	level := extOrgLevel(orgID)
	agg := &org.NewAggregate(orgID).Aggregate
	return extMigrationLevel{
		extIDPLevel: level,
		notFoundID:  "EXTIDP-Mo3dR8",
		oauthAdded: func(s extMigrationSource) eventstore.Command {
			return org.NewOAuthIDPAddedEvent(context.Background(), agg, "id1", s.name, s.clientID, s.secret,
				s.authorizationEndpoint, s.tokenEndpoint, s.userEndpoint, s.idAttribute, s.scopes, s.usePKCE, s.options)
		},
		oauthChanged: func(changes ...idp.OAuthIDPChanges) eventstore.Command {
			event, err := org.NewOAuthIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		oidcAdded: org.NewOIDCIDPAddedEvent(context.Background(), agg, "id1", "OIDC", "https://issuer.example.com", "clientID",
			extSecret("secret"), []string{"openid"}, false, false, idp.Options{}),
		migrated: func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return org.NewOAuthIDPMigratedYandexEvent(context.Background(), agg, "id1", name, clientID, secret, scopes, options)
		},
		migrate: func(c *Commands, id string, migration YandexProviderMigration) (*domain.ObjectDetails, error) {
			return c.MigrateOrgGenericOAuthToYandexProvider(level.ctx, orgID, id, migration)
		},
		updateOAuth: func(c *Commands, id string) (*domain.ObjectDetails, error) {
			return c.UpdateOrgGenericOAuthProvider(level.ctx, orgID, id, extGenericOAuthUpdate())
		},
	}
}

func extGenericOAuthUpdate() GenericOAuthProvider {
	source := extYandexSource()
	return GenericOAuthProvider{
		Name:                  "changed",
		ClientID:              source.clientID,
		AuthorizationEndpoint: source.authorizationEndpoint,
		TokenEndpoint:         source.tokenEndpoint,
		UserEndpoint:          source.userEndpoint,
		IDAttribute:           source.idAttribute,
	}
}

func extMigrationLevels() []extMigrationLevel {
	return []extMigrationLevel{extInstanceMigrationLevel("instance1"), extOrgMigrationLevel("org1")}
}

func TestCommandSide_MigrateGenericOAuthToYandex(t *testing.T) {
	for _, level := range extMigrationLevels() {
		t.Run(level.name, func(t *testing.T) {
			t.Run("invalid id", func(t *testing.T) {
				for name, id := range map[string]string{"missing": "", "blank": "  ", "too long": extLong(201)} {
					t.Run(name, func(t *testing.T) {
						c := &Commands{eventstore: expectEventstore()(t), idpConfigEncryption: extUnusedEncryption(t)}
						_, err := level.migrate(c, id, YandexProviderMigration{})
						assert.True(t, extIsInvalidArgument("EXTIDP-Ci4dK7")(err), "got wrong err: %v", err)
					})
				}
			})

			source := extYandexSource()
			notFound := map[string][]eventstore.Command{
				"not existing":     nil,
				"removed":          {level.oauthAdded(source), level.removed},
				"generic OIDC":     {level.oidcAdded},
				"native Yandex":    {level.yandexAdded("Yandex", "clientID", extSecret("secret"), nil, idp.Options{})},
				"native VK ID":     {level.vkidAdded("VK ID", "clientID", nil, nil, idp.Options{})},
				"already migrated": {level.oauthAdded(source), level.migrated("Yandex", "clientID", extSecret("secret"), nil, idp.Options{})},
			}
			for name, events := range notFound {
				t.Run(name, func(t *testing.T) {
					c := &Commands{eventstore: expectEventstore(extExpectStored(events...))(t), idpConfigEncryption: extUnusedEncryption(t)}
					_, err := level.migrate(c, "id1", YandexProviderMigration{})
					assert.True(t, extIsNotFound(level.notFoundID)(err), "got wrong err: %v", err)
				})
			}

			refused := []struct {
				name   string
				change func(*extMigrationSource)
				errID  string
			}{
				{"other id attribute", func(s *extMigrationSource) { s.idAttribute = "psuid" }, "EXTIDP-Mi4aT8"},
				{"login as id attribute", func(s *extMigrationSource) { s.idAttribute = "login" }, "EXTIDP-Mi4aT8"},
				{"id attribute with other case", func(s *extMigrationSource) { s.idAttribute = "ID" }, "EXTIDP-Mi4aT8"},
				{"no id attribute", func(s *extMigrationSource) { s.idAttribute = "" }, "EXTIDP-Mi4aT8"},
				{"provider other than Yandex", func(s *extMigrationSource) {
					s.authorizationEndpoint = "https://github.com/login/oauth/authorize"
					s.tokenEndpoint = "https://github.com/login/oauth/access_token"
					s.userEndpoint = "https://api.github.com/user"
				}, "EXTIDP-Me7pK3"},
				{"foreign authorization endpoint", func(s *extMigrationSource) { s.authorizationEndpoint = "https://oauth.example.com/authorize" }, "EXTIDP-Me7pK3"},
				{"foreign token endpoint", func(s *extMigrationSource) { s.tokenEndpoint = "https://oauth.example.com/token" }, "EXTIDP-Me7pK3"},
				{"foreign user endpoint", func(s *extMigrationSource) { s.userEndpoint = "https://api.example.com/info" }, "EXTIDP-Me7pK3"},
				{"lookalike host", func(s *extMigrationSource) { s.tokenEndpoint = "https://oauth.yandex.ru.example.com/token" }, "EXTIDP-Me7pK3"},
				{"yandex host as userinfo of the URL", func(s *extMigrationSource) { s.tokenEndpoint = "https://oauth.yandex.ru@example.com/token" }, "EXTIDP-Me7pK3"},
				{"credentials in the URL", func(s *extMigrationSource) { s.tokenEndpoint = "https://user:pass@oauth.yandex.ru/token" }, "EXTIDP-Me7pK3"},
				{"without TLS", func(s *extMigrationSource) { s.tokenEndpoint = "http://oauth.yandex.ru/token" }, "EXTIDP-Me7pK3"},
				{"other port", func(s *extMigrationSource) { s.tokenEndpoint = "https://oauth.yandex.ru:8443/token" }, "EXTIDP-Me7pK3"},
				{"other path", func(s *extMigrationSource) { s.userEndpoint = "https://login.yandex.ru/other" }, "EXTIDP-Me7pK3"},
				{"unparsable endpoint", func(s *extMigrationSource) { s.userEndpoint = "https://login.yandex.ru/\x7f" }, "EXTIDP-Me7pK3"},
				{"no stored secret", func(s *extMigrationSource) { s.secret = nil }, "EXTIDP-Ms9kQ1"},
				{"stored name too long", func(s *extMigrationSource) { s.name = extLong(201) }, "EXTIDP-Cn7hQ5"},
				{"stored scopes too many", func(s *extMigrationSource) { s.scopes = extScopes(21) }, "EXTIDP-Cp5mV3"},
			}
			for _, tt := range refused {
				t.Run("refused: "+tt.name, func(t *testing.T) {
					source := extYandexSource()
					tt.change(&source)
					c := &Commands{eventstore: expectEventstore(extExpectStored(level.oauthAdded(source)))(t), idpConfigEncryption: extUnusedEncryption(t)}
					_, err := level.migrate(c, "id1", YandexProviderMigration{})
					assert.ErrorContains(t, err, tt.errID)
					assert.True(t, zerrors.IsPreconditionFailed(err) || zerrors.IsErrorInvalidArgument(err), "got wrong err: %v", err)
				})
			}

			invalid := []struct {
				name      string
				migration YandexProviderMigration
				errID     string
			}{
				{"name too long", YandexProviderMigration{Name: extLong(201)}, "EXTIDP-Cn7hQ5"},
				{"client id too long", YandexProviderMigration{ClientID: extLong(201), ClientSecret: "new"}, "EXTIDP-Cc2pL9"},
				{"client secret too long", YandexProviderMigration{ClientSecret: extLong(201)}, "EXTIDP-Cs9wB2"},
				{"too many scopes", YandexProviderMigration{Scopes: extScopes(21)}, "EXTIDP-Cp5mV3"},
				{"empty scope", YandexProviderMigration{Scopes: []string{"login:email", " "}}, "EXTIDP-Cq8jR6"},
				{"scope too long", YandexProviderMigration{Scopes: []string{extLong(101)}}, "EXTIDP-Cq8jR6"},
				{"other client id without its secret", YandexProviderMigration{ClientID: "otherClientID"}, "EXTIDP-Mc2sW6"},
				{"other client id with blank secret", YandexProviderMigration{ClientID: "otherClientID", ClientSecret: "  "}, "EXTIDP-Mc2sW6"},
			}
			for _, tt := range invalid {
				t.Run("invalid input: "+tt.name, func(t *testing.T) {
					c := &Commands{eventstore: expectEventstore(extExpectStored(level.oauthAdded(source)))(t), idpConfigEncryption: extUnusedEncryption(t)}
					_, err := level.migrate(c, "id1", tt.migration)
					assert.True(t, extIsInvalidArgument(tt.errID)(err), "got wrong err: %v", err)
				})
			}

			noOptions := idp.Options{}
			replaced := extAllOptions()
			ok := []struct {
				name       string
				stored     []eventstore.Command
				migration  YandexProviderMigration
				encryption func(*testing.T) crypto.AuthEncryptionAlgorithm
				want       eventstore.Command
			}{
				{
					// the stored secret is copied without being decrypted
					name:       "all values of the generic provider are kept",
					stored:     []eventstore.Command{level.oauthAdded(source)},
					encryption: extUnusedEncryption,
					want:       level.migrated("Yandex generic", "clientID", extSecret("secret"), []string{"login:email", "login:info"}, source.options),
				},
				{
					name: "the current values are kept",
					stored: []eventstore.Command{
						level.oauthAdded(source),
						level.oauthChanged(idp.ChangeOAuthClientSecret(extSecret("rotated")), idp.ChangeOAuthScopes([]string{"login:email"})),
						level.oauthChanged(idp.ChangeOAuthName("renamed"), idp.ChangeOAuthOptions((&source.options).Changes(idp.Options{AssumeEmailVerified: true}))),
					},
					encryption: extUnusedEncryption,
					want:       level.migrated("renamed", "clientID", extSecret("rotated"), []string{"login:email"}, idp.Options{AssumeEmailVerified: true}),
				},
				{
					name: ".com endpoints, a query of the user endpoint and the default port are accepted",
					stored: []eventstore.Command{level.oauthAdded(func() extMigrationSource {
						s := extYandexSource()
						s.authorizationEndpoint = "https://oauth.yandex.com/authorize"
						s.tokenEndpoint = "https://OAuth.Yandex.com:443/token"
						s.userEndpoint = "https://login.yandex.ru/info?format=json"
						s.usePKCE = true
						return s
					}())},
					encryption: extUnusedEncryption,
					want:       level.migrated("Yandex generic", "clientID", extSecret("secret"), []string{"login:email", "login:info"}, source.options),
				},
				{
					name: "empty name and scopes get the defaults",
					stored: []eventstore.Command{level.oauthAdded(func() extMigrationSource {
						s := extYandexSource()
						s.name, s.scopes = "", nil
						return s
					}())},
					encryption: extUnusedEncryption,
					want:       level.migrated("Yandex", "clientID", extSecret("secret"), yandex.DefaultScopes(), source.options),
				},
				{
					name:   "values of the request replace the stored ones",
					stored: []eventstore.Command{level.oauthAdded(source)},
					migration: YandexProviderMigration{
						Name:         " new name ",
						ClientID:     "otherClientID",
						ClientSecret: " newSecret ",
						Scopes:       []string{"login:email"},
						IDPOptions:   &replaced,
					},
					encryption: extTestEncryption,
					want:       level.migrated("new name", "otherClientID", extSecret("newSecret"), []string{"login:email"}, replaced),
				},
				{
					name:       "the same client id keeps the secret",
					stored:     []eventstore.Command{level.oauthAdded(source)},
					migration:  YandexProviderMigration{ClientID: " clientID "},
					encryption: extUnusedEncryption,
					want:       level.migrated("Yandex generic", "clientID", extSecret("secret"), []string{"login:email", "login:info"}, source.options),
				},
				{
					name:       "set options replace all stored ones, even if empty",
					stored:     []eventstore.Command{level.oauthAdded(source)},
					migration:  YandexProviderMigration{IDPOptions: &noOptions},
					encryption: extUnusedEncryption,
					want:       level.migrated("Yandex generic", "clientID", extSecret("secret"), []string{"login:email", "login:info"}, noOptions),
				},
			}
			for _, tt := range ok {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(tt.stored...), expectPush(tt.want))(t),
						idpConfigEncryption: tt.encryption(t),
					}
					details, err := level.migrate(c, " id1 ", tt.migration)
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}
		})
	}
}

func TestCommandSide_MigrateGenericOAuthToYandexOfOtherOwner(t *testing.T) {
	tests := []struct {
		name   string
		owner  extMigrationLevel
		caller extMigrationLevel
	}{
		{"other organization", extOrgMigrationLevel("org1"), extOrgMigrationLevel("org2")},
		{"other instance", extInstanceMigrationLevel("instance1"), extInstanceMigrationLevel("instance2")},
		{"organization migrates instance provider", extInstanceMigrationLevel("instance1"), extOrgMigrationLevel("org1")},
		{"instance migrates organization provider", extOrgMigrationLevel("org1"), extInstanceMigrationLevel("instance1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Commands{
				eventstore:          expectEventstore(extExpectStored(tt.owner.oauthAdded(extYandexSource())))(t),
				idpConfigEncryption: extUnusedEncryption(t),
			}
			_, err := tt.caller.migrate(c, "id1", YandexProviderMigration{})
			assert.True(t, extIsNotFound(tt.caller.notFoundID)(err), "got wrong err: %v", err)
		})
	}
}

// Every reader of the events must see the migrated provider as a Yandex ID provider
// and not as generic OAuth provider anymore.
func TestCommandSide_MigratedYandexProvider(t *testing.T) {
	for _, level := range extMigrationLevels() {
		t.Run(level.name, func(t *testing.T) {
			source := extYandexSource()
			stored := []eventstore.Command{
				level.oauthAdded(source),
				level.migrated("Yandex", "clientID", source.secret, []string{"login:email"}, source.options),
			}

			t.Run("generic OAuth write model", func(t *testing.T) {
				var writeModel eventstore.QueryReducer = NewOAuthOrgIDPWriteModel(level.resourceOwner, "id1")
				if level.name == "instance" {
					writeModel = NewOAuthInstanceIDPWriteModel(level.resourceOwner, "id1")
				}
				extReduce(t, writeModel, stored...)
				var state domain.IDPState
				switch wm := writeModel.(type) {
				case *InstanceOAuthIDPWriteModel:
					state = wm.State
				case *OrgOAuthIDPWriteModel:
					state = wm.State
				}
				assert.Equal(t, domain.IDPStateMigrated, state)
				assert.False(t, state.Exists())
			})

			t.Run("type and provider", func(t *testing.T) {
				typeModel := NewIDPTypeWriteModel("id1")
				extReduce(t, typeModel, stored...)
				assert.Equal(t, domain.IDPTypeYandex, typeModel.Type)
				assert.Equal(t, domain.IDPStateActive, typeModel.State)
				assert.Equal(t, level.resourceOwner, typeModel.ResourceOwner)

				writeModel, err := level.idType(typeModel.Type)
				require.NoError(t, err)
				extReduce(t, writeModel, stored...)
				provider, err := writeModel.ToProvider("https://zitadel.example.com/idps/callback", extTestEncryption(t), nil)
				require.NoError(t, err)
				yandexProvider, ok := provider.(*yandex.Provider)
				require.True(t, ok, "%T", provider)
				// the copied secret is the one the provider decrypts
				assert.Equal(t, "secret", yandexProvider.OAuthConfig().ClientSecret)
				assert.Equal(t, "clientID", yandexProvider.OAuthConfig().ClientID)
				assert.Equal(t, []string{"login:email"}, yandexProvider.OAuthConfig().Scopes)
				assert.True(t, yandexProvider.IsAutoCreation())
				assert.True(t, yandexProvider.IsAutoUpdate())
			})

			t.Run("Yandex provider can be updated", func(t *testing.T) {
				want := level.yandexChanged(idp.ChangeYandexName("renamed"))
				c := &Commands{
					eventstore:          expectEventstore(extExpectStored(stored...), expectPush(want))(t),
					idpConfigEncryption: extUnusedEncryption(t),
				}
				_, err := level.updateYandex(c, "id1", YandexProvider{
					Name: "renamed", ClientID: "clientID", Scopes: []string{"login:email"}, IDPOptions: source.options,
				})
				require.NoError(t, err)
			})

			t.Run("generic OAuth provider cannot be updated anymore", func(t *testing.T) {
				c := &Commands{eventstore: expectEventstore(extExpectStored(stored...))(t), idpConfigEncryption: extUnusedEncryption(t)}
				_, err := level.updateOAuth(c, "id1")
				assert.True(t, zerrors.IsNotFound(err), "got wrong err: %v", err)
			})

			t.Run("provider can be removed", func(t *testing.T) {
				c := &Commands{eventstore: expectEventstore(extExpectStored(stored...), expectPush(level.removed))(t)}
				_, err := level.deleteIDP(c, "id1")
				require.NoError(t, err)

				typeModel := NewIDPTypeWriteModel("id1")
				extReduce(t, typeModel, append(slices.Clone(stored), level.removed)...)
				assert.Equal(t, domain.IDPStateRemoved, typeModel.State)
			})
		})
	}
}

// The event types and the JSON keys are persisted and must never change.
func TestOAuthIDPMigratedYandexEvent(t *testing.T) {
	assert.Equal(t, eventstore.EventType("instance.idp.ext.oauth.migrated.yandex"), instance.OAuthIDPMigratedYandexEventType)
	assert.Equal(t, eventstore.EventType("org.idp.ext.oauth.migrated.yandex"), org.OAuthIDPMigratedYandexEventType)

	for _, level := range extMigrationLevels() {
		t.Run(level.name, func(t *testing.T) {
			event := level.migrated("Yandex", "clientID", extSecret("secret"), []string{"login:email"}, extAllOptions())
			data, err := eventstore.EventData(event)
			require.NoError(t, err)
			assert.JSONEq(t, `{"id":"id1","name":"Yandex","clientId":"clientID",`+
				`"clientSecret":{"CryptoType":0,"Algorithm":"enc","KeyID":"id","Crypted":"ZW5jcnlwdGVkOnNlY3JldA=="},`+
				`"scopes":["login:email"],"isCreationAllowed":true,"isLinkingAllowed":true,"isAutoCreation":true,`+
				`"isAutoUpdate":true,"autoLinkingOption":2,"assumeEmailVerified":true}`, string(data))
			assert.Nil(t, event.UniqueConstraints())
		})
	}
}
