package command

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/repository/mock"
	id_mock "github.com/zitadel/zitadel/internal/id/mock"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// extIDPLevel binds the events and commands of one level, so that every case runs
// for instance and for organization providers.
type extIDPLevel struct {
	name          string
	resourceOwner string
	ctx           context.Context
	idType        func(t domain.IDPType) (*AllIDPWriteModel, error)

	secretRequiredID string
	yandexNotFoundID string
	vkidNotFoundID   string

	yandexAdded   func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command
	yandexChanged func(changes ...idp.YandexIDPChanges) eventstore.Command
	vkidAdded     func(name, clientID string, serviceToken *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command
	vkidChanged   func(changes ...idp.VKIDIDPChanges) eventstore.Command
	removed       eventstore.Command

	addYandex    func(c *Commands, provider YandexProvider) (string, *domain.ObjectDetails, error)
	updateYandex func(c *Commands, id string, provider YandexProvider) (*domain.ObjectDetails, error)
	addVKID      func(c *Commands, provider VKIDProvider) (string, *domain.ObjectDetails, error)
	updateVKID   func(c *Commands, id string, provider VKIDProvider) (*domain.ObjectDetails, error)
	deleteIDP    func(c *Commands, id string) (*domain.ObjectDetails, error)
	existsIDP    func(c *Commands, id string) (bool, error)
}

func extInstanceLevel(instanceID string) extIDPLevel {
	ctx := authz.WithInstanceID(context.Background(), instanceID)
	agg := &instance.NewAggregate(instanceID).Aggregate
	return extIDPLevel{
		name:          "instance",
		resourceOwner: instanceID,
		ctx:           ctx,
		idType: func(t domain.IDPType) (*AllIDPWriteModel, error) {
			return NewAllIDPWriteModel(instanceID, true, "id1", t)
		},
		secretRequiredID: "EXTIDP-Ik4sN6",
		yandexNotFoundID: "EXTIDP-Iy6nT3",
		vkidNotFoundID:   "EXTIDP-Iv2kH8",
		yandexAdded: func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return instance.NewYandexIDPAddedEvent(context.Background(), agg, "id1", name, clientID, secret, scopes, options)
		},
		yandexChanged: func(changes ...idp.YandexIDPChanges) eventstore.Command {
			event, err := instance.NewYandexIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		vkidAdded: func(name, clientID string, serviceToken *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return instance.NewVKIDIDPAddedEvent(context.Background(), agg, "id1", name, clientID, serviceToken, scopes, options)
		},
		vkidChanged: func(changes ...idp.VKIDIDPChanges) eventstore.Command {
			event, err := instance.NewVKIDIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		removed: instance.NewIDPRemovedEvent(context.Background(), agg, "id1"),
		addYandex: func(c *Commands, provider YandexProvider) (string, *domain.ObjectDetails, error) {
			return c.AddInstanceYandexProvider(ctx, provider)
		},
		updateYandex: func(c *Commands, id string, provider YandexProvider) (*domain.ObjectDetails, error) {
			return c.UpdateInstanceYandexProvider(ctx, id, provider)
		},
		addVKID: func(c *Commands, provider VKIDProvider) (string, *domain.ObjectDetails, error) {
			return c.AddInstanceVKIDProvider(ctx, provider)
		},
		updateVKID: func(c *Commands, id string, provider VKIDProvider) (*domain.ObjectDetails, error) {
			return c.UpdateInstanceVKIDProvider(ctx, id, provider)
		},
		deleteIDP: func(c *Commands, id string) (*domain.ObjectDetails, error) {
			return c.DeleteInstanceProvider(ctx, id)
		},
		existsIDP: func(c *Commands, id string) (bool, error) {
			return ExistsInstanceIDP(ctx, c.eventstore.Filter, id) //nolint:staticcheck
		},
	}
}

func extOrgLevel(orgID string) extIDPLevel {
	ctx := context.Background()
	agg := &org.NewAggregate(orgID).Aggregate
	return extIDPLevel{
		name:          "org",
		resourceOwner: orgID,
		ctx:           ctx,
		idType: func(t domain.IDPType) (*AllIDPWriteModel, error) {
			return NewAllIDPWriteModel(orgID, false, "id1", t)
		},
		secretRequiredID: "EXTIDP-Ok7tD2",
		yandexNotFoundID: "EXTIDP-Oy9rF4",
		vkidNotFoundID:   "EXTIDP-Ov5cW7",
		yandexAdded: func(name, clientID string, secret *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return org.NewYandexIDPAddedEvent(context.Background(), agg, "id1", name, clientID, secret, scopes, options)
		},
		yandexChanged: func(changes ...idp.YandexIDPChanges) eventstore.Command {
			event, err := org.NewYandexIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		vkidAdded: func(name, clientID string, serviceToken *crypto.CryptoValue, scopes []string, options idp.Options) eventstore.Command {
			return org.NewVKIDIDPAddedEvent(context.Background(), agg, "id1", name, clientID, serviceToken, scopes, options)
		},
		vkidChanged: func(changes ...idp.VKIDIDPChanges) eventstore.Command {
			event, err := org.NewVKIDIDPChangedEvent(context.Background(), agg, "id1", changes)
			if err != nil {
				panic(err)
			}
			return event
		},
		removed: org.NewIDPRemovedEvent(context.Background(), agg, "id1"),
		addYandex: func(c *Commands, provider YandexProvider) (string, *domain.ObjectDetails, error) {
			return c.AddOrgYandexProvider(ctx, orgID, provider)
		},
		updateYandex: func(c *Commands, id string, provider YandexProvider) (*domain.ObjectDetails, error) {
			return c.UpdateOrgYandexProvider(ctx, orgID, id, provider)
		},
		addVKID: func(c *Commands, provider VKIDProvider) (string, *domain.ObjectDetails, error) {
			return c.AddOrgVKIDProvider(ctx, orgID, provider)
		},
		updateVKID: func(c *Commands, id string, provider VKIDProvider) (*domain.ObjectDetails, error) {
			return c.UpdateOrgVKIDProvider(ctx, orgID, id, provider)
		},
		deleteIDP: func(c *Commands, id string) (*domain.ObjectDetails, error) {
			return c.DeleteOrgProvider(ctx, orgID, id)
		},
		existsIDP: func(c *Commands, id string) (bool, error) {
			return ExistsOrgIDP(ctx, c.eventstore.Filter, id, orgID) //nolint:staticcheck
		},
	}
}

func extIDPLevels() []extIDPLevel {
	return []extIDPLevel{extInstanceLevel("instance1"), extOrgLevel("org1")}
}

// extExpectStored returns only the stored events matching the resource owner, aggregate types,
// aggregate IDs and event types of the query. The event data filter is not applied.
func extExpectStored(stored ...eventstore.Command) expect {
	return func(m *mock.MockRepository) {
		m.MockQuerier.EXPECT().FilterToReducer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, query *eventstore.SearchQueryBuilder, reduce eventstore.Reducer) error {
				for _, command := range query.Matches(stored...) {
					if err := reduce(eventFromEventPusher(command)); err != nil {
						return err
					}
				}
				return nil
			},
		)
	}
}

const extEncryptionPrefix = "encrypted:"

// extTestEncryption transforms values visibly, so that an expected event proves that a value was encrypted.
func extTestEncryption(t *testing.T) crypto.AuthEncryptionAlgorithm {
	alg := crypto.NewMockAuthEncryptionAlgorithm(gomock.NewController(t))
	alg.EXPECT().Algorithm().AnyTimes().Return("enc")
	alg.EXPECT().EncryptionKeyID().AnyTimes().Return("id")
	alg.EXPECT().DecryptionKeyIDs().AnyTimes().Return([]string{"id"})
	alg.EXPECT().Encrypt(gomock.Any()).AnyTimes().DoAndReturn(func(value []byte) ([]byte, error) {
		return append([]byte(extEncryptionPrefix), value...), nil
	})
	alg.EXPECT().DecryptString(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(value []byte, _ string) (string, error) {
		plain, ok := bytes.CutPrefix(value, []byte(extEncryptionPrefix))
		if !ok {
			return "", errors.New("value is not encrypted")
		}
		return string(plain), nil
	})
	return alg
}

// extUnusedEncryption fails the test if a command uses the encryption.
func extUnusedEncryption(t *testing.T) crypto.AuthEncryptionAlgorithm {
	return crypto.NewMockAuthEncryptionAlgorithm(gomock.NewController(t))
}

func extSecret(plain string) *crypto.CryptoValue {
	return &crypto.CryptoValue{
		CryptoType: crypto.TypeEncryption,
		Algorithm:  "enc",
		KeyID:      "id",
		Crypted:    []byte(extEncryptionPrefix + plain),
	}
}

func extAllOptions() idp.Options {
	return idp.Options{
		IsCreationAllowed:   true,
		IsLinkingAllowed:    true,
		IsAutoCreation:      true,
		IsAutoUpdate:        true,
		AutoLinkingOption:   domain.AutoLinkingOptionEmail,
		AssumeEmailVerified: true,
	}
}

func extAllOptionChanges() idp.OptionChanges {
	options := extAllOptions()
	return (&idp.Options{}).Changes(options)
}

func extIsInvalidArgument(id string) func(error) bool {
	return func(err error) bool {
		return errors.Is(err, zerrors.ThrowInvalidArgument(nil, id, "Errors.Invalid.Argument"))
	}
}

func extIsNotFound(id string) func(error) bool {
	return func(err error) bool {
		return zerrors.IsNotFound(err) && strings.Contains(err.Error(), id)
	}
}

func extLong(length int) string {
	return strings.Repeat("a", length)
}

func extScopes(count int) []string {
	return slices.Repeat([]string{"scope"}, count)
}

type extInvalidYandex struct {
	name     string
	provider YandexProvider
	errID    string
}

// extInvalidYandexProviders are invalid for adding and for updating a provider.
func extInvalidYandexProviders() []extInvalidYandex {
	valid := func(change func(*YandexProvider)) YandexProvider {
		provider := YandexProvider{ClientID: "clientID", ClientSecret: "secret"}
		change(&provider)
		return provider
	}
	return []extInvalidYandex{
		{"name too long", valid(func(p *YandexProvider) { p.Name = extLong(201) }), "EXTIDP-Cn7hQ5"},
		{"client id missing", valid(func(p *YandexProvider) { p.ClientID = "" }), "EXTIDP-Cc2pL9"},
		{"client id blank", valid(func(p *YandexProvider) { p.ClientID = " \t " }), "EXTIDP-Cc2pL9"},
		{"client id too long", valid(func(p *YandexProvider) { p.ClientID = extLong(201) }), "EXTIDP-Cc2pL9"},
		{"client secret too long", valid(func(p *YandexProvider) { p.ClientSecret = extLong(201) }), "EXTIDP-Cs9wB2"},
		{"too many scopes", valid(func(p *YandexProvider) { p.Scopes = extScopes(21) }), "EXTIDP-Cp5mV3"},
		{"empty scope", valid(func(p *YandexProvider) { p.Scopes = []string{"login:email", ""} }), "EXTIDP-Cq8jR6"},
		{"blank scope", valid(func(p *YandexProvider) { p.Scopes = []string{"  "} }), "EXTIDP-Cq8jR6"},
		{"scope too long", valid(func(p *YandexProvider) { p.Scopes = []string{extLong(101)} }), "EXTIDP-Cq8jR6"},
	}
}

type extInvalidVKID struct {
	name     string
	provider VKIDProvider
	errID    string
}

// extInvalidVKIDProviders are invalid for adding and for updating a provider.
func extInvalidVKIDProviders() []extInvalidVKID {
	valid := func(change func(*VKIDProvider)) VKIDProvider {
		provider := VKIDProvider{ClientID: "clientID"}
		change(&provider)
		return provider
	}
	return []extInvalidVKID{
		{"name too long", valid(func(p *VKIDProvider) { p.Name = extLong(201) }), "EXTIDP-Cn7hQ5"},
		{"client id missing", valid(func(p *VKIDProvider) { p.ClientID = "" }), "EXTIDP-Cc2pL9"},
		{"client id blank", valid(func(p *VKIDProvider) { p.ClientID = "   " }), "EXTIDP-Cc2pL9"},
		{"client id too long", valid(func(p *VKIDProvider) { p.ClientID = extLong(201) }), "EXTIDP-Cc2pL9"},
		{"service token too long", valid(func(p *VKIDProvider) { p.ServiceToken = extLong(501) }), "EXTIDP-Ct6nF1"},
		{"set and remove service token", valid(func(p *VKIDProvider) { p.ServiceToken, p.RemoveServiceToken = "token", true }), "EXTIDP-Cr3xM8"},
		{"too many scopes", valid(func(p *VKIDProvider) { p.Scopes = extScopes(21) }), "EXTIDP-Cp5mV3"},
		{"empty scope", valid(func(p *VKIDProvider) { p.Scopes = []string{""} }), "EXTIDP-Cq8jR6"},
		{"scope too long", valid(func(p *VKIDProvider) { p.Scopes = []string{extLong(101)} }), "EXTIDP-Cq8jR6"},
	}
}

func TestCommandSide_AddYandexIDP(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			t.Run("invalid input", func(t *testing.T) {
				cases := append(extInvalidYandexProviders(),
					extInvalidYandex{"client secret missing", YandexProvider{ClientID: "clientID"}, level.secretRequiredID},
					extInvalidYandex{"client secret blank", YandexProvider{ClientID: "clientID", ClientSecret: "  "}, level.secretRequiredID},
				)
				for _, tt := range cases {
					t.Run(tt.name, func(t *testing.T) {
						c := &Commands{
							eventstore:          expectEventstore()(t),
							idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
							idpConfigEncryption: extUnusedEncryption(t),
						}
						_, _, err := level.addYandex(c, tt.provider)
						assert.True(t, extIsInvalidArgument(tt.errID)(err), "got wrong err: %v", err)
					})
				}
			})

			longName := strings.Repeat("я", 200) // the limits count characters, not bytes
			ok := []struct {
				name     string
				provider YandexProvider
				want     eventstore.Command
			}{
				{
					name:     "defaults",
					provider: YandexProvider{ClientID: "clientID", ClientSecret: "secret"},
					want: level.yandexAdded("Yandex", "clientID", extSecret("secret"),
						[]string{"login:email", "login:info"}, idp.Options{}),
				},
				{
					name: "all values trimmed",
					provider: YandexProvider{
						Name:         " My Yandex ",
						ClientID:     " clientID ",
						ClientSecret: " secret ",
						Scopes:       []string{" login:email ", "login:avatar"},
						IDPOptions:   extAllOptions(),
					},
					want: level.yandexAdded("My Yandex", "clientID", extSecret("secret"),
						[]string{"login:email", "login:avatar"}, extAllOptions()),
				},
				{
					name: "values at the limits",
					provider: YandexProvider{
						Name:         longName,
						ClientID:     extLong(200),
						ClientSecret: extLong(200),
						Scopes:       slices.Repeat([]string{extLong(100)}, 20),
					},
					want: level.yandexAdded(longName, extLong(200), extSecret(extLong(200)),
						slices.Repeat([]string{extLong(100)}, 20), idp.Options{}),
				},
			}
			for _, tt := range ok {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(), expectPush(tt.want))(t),
						idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
						idpConfigEncryption: extTestEncryption(t),
					}
					id, details, err := level.addYandex(c, tt.provider)
					require.NoError(t, err)
					assert.Equal(t, "id1", id)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}

			t.Run("encryption fails, nothing is pushed", func(t *testing.T) {
				alg := crypto.NewMockAuthEncryptionAlgorithm(gomock.NewController(t))
				alg.EXPECT().Encrypt(gomock.Any()).Return(nil, errors.New("encryption failed"))
				c := &Commands{
					eventstore:          expectEventstore(extExpectStored())(t),
					idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
					idpConfigEncryption: alg,
				}
				_, _, err := level.addYandex(c, YandexProvider{ClientID: "clientID", ClientSecret: "secret"})
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "secret")
			})
		})
	}
}

func TestCommandSide_UpdateYandexIDP(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			stored := func() eventstore.Command {
				return level.yandexAdded("Yandex", "clientID", extSecret("secret"),
					[]string{"login:email", "login:info"}, idp.Options{})
			}

			t.Run("invalid input", func(t *testing.T) {
				for _, tt := range extInvalidYandexProviders() {
					t.Run(tt.name, func(t *testing.T) {
						c := &Commands{eventstore: expectEventstore()(t), idpConfigEncryption: extUnusedEncryption(t)}
						_, err := level.updateYandex(c, "id1", tt.provider)
						assert.True(t, extIsInvalidArgument(tt.errID)(err), "got wrong err: %v", err)
					})
				}
				for name, id := range map[string]string{"id missing": "", "id blank": "  ", "id too long": extLong(201)} {
					t.Run(name, func(t *testing.T) {
						c := &Commands{eventstore: expectEventstore()(t), idpConfigEncryption: extUnusedEncryption(t)}
						_, err := level.updateYandex(c, id, YandexProvider{ClientID: "clientID"})
						assert.True(t, extIsInvalidArgument("EXTIDP-Ci4dK7")(err), "got wrong err: %v", err)
					})
				}
			})

			notFound := map[string][]eventstore.Command{
				"not existing": nil,
				"removed":      {stored(), level.removed},
				"other type":   {level.vkidAdded("VK ID", "clientID", nil, []string{"email"}, idp.Options{})},
			}
			for name, events := range notFound {
				t.Run(name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(events...))(t),
						idpConfigEncryption: extUnusedEncryption(t),
					}
					_, err := level.updateYandex(c, "id1", YandexProvider{ClientID: "clientID", ClientSecret: "other"})
					assert.True(t, extIsNotFound(level.yandexNotFoundID)(err), "got wrong err: %v", err)
				})
			}

			noChange := map[string]YandexProvider{
				"no change with defaults": {ClientID: "clientID"},
				"no change with the stored values": {
					Name:         "Yandex",
					ClientID:     " clientID ",
					ClientSecret: "   ",
					Scopes:       []string{"login:email", "login:info"},
				},
			}
			for name, provider := range noChange {
				t.Run(name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(stored()))(t),
						idpConfigEncryption: extUnusedEncryption(t),
					}
					details, err := level.updateYandex(c, "id1", provider)
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}

			ok := []struct {
				name       string
				provider   YandexProvider
				encryption func(*testing.T) crypto.AuthEncryptionAlgorithm
				want       eventstore.Command
			}{
				{
					name:       "empty secret is kept",
					provider:   YandexProvider{Name: "renamed", ClientID: "clientID2"},
					encryption: extUnusedEncryption,
					want:       level.yandexChanged(idp.ChangeYandexName("renamed"), idp.ChangeYandexClientID("clientID2")),
				},
				{
					name:       "blank secret is kept",
					provider:   YandexProvider{ClientID: "clientID", ClientSecret: " \n ", Scopes: []string{"login:email"}},
					encryption: extUnusedEncryption,
					want:       level.yandexChanged(idp.ChangeYandexScopes([]string{"login:email"})),
				},
				{
					name:       "secret only",
					provider:   YandexProvider{ClientID: "clientID", ClientSecret: " newSecret "},
					encryption: extTestEncryption,
					want:       level.yandexChanged(idp.ChangeYandexClientSecret(extSecret("newSecret"))),
				},
				{
					name: "everything",
					provider: YandexProvider{
						Name:         "renamed",
						ClientID:     "clientID2",
						ClientSecret: "newSecret",
						Scopes:       []string{"login:email"},
						IDPOptions:   extAllOptions(),
					},
					encryption: extTestEncryption,
					want: level.yandexChanged(
						idp.ChangeYandexClientSecret(extSecret("newSecret")),
						idp.ChangeYandexName("renamed"),
						idp.ChangeYandexClientID("clientID2"),
						idp.ChangeYandexScopes([]string{"login:email"}),
						idp.ChangeYandexOptions(extAllOptionChanges()),
					),
				},
			}
			for _, tt := range ok {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(stored()), expectPush(tt.want))(t),
						idpConfigEncryption: tt.encryption(t),
					}
					details, err := level.updateYandex(c, " id1 ", tt.provider)
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}
		})
	}
}

func TestCommandSide_AddVKIDIDP(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			t.Run("invalid input", func(t *testing.T) {
				for _, tt := range extInvalidVKIDProviders() {
					t.Run(tt.name, func(t *testing.T) {
						c := &Commands{
							eventstore:          expectEventstore()(t),
							idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
							idpConfigEncryption: extUnusedEncryption(t),
						}
						_, _, err := level.addVKID(c, tt.provider)
						assert.True(t, extIsInvalidArgument(tt.errID)(err), "got wrong err: %v", err)
					})
				}
			})

			ok := []struct {
				name       string
				provider   VKIDProvider
				encryption func(*testing.T) crypto.AuthEncryptionAlgorithm
				want       eventstore.Command
			}{
				{
					// the zero options keep the email of VK ID untrusted
					name:       "public application with defaults",
					provider:   VKIDProvider{ClientID: "clientID"},
					encryption: extUnusedEncryption,
					want:       level.vkidAdded("VK ID", "clientID", nil, []string{"email"}, idp.Options{}),
				},
				{
					name:       "blank service token is a public application",
					provider:   VKIDProvider{ClientID: "clientID", ServiceToken: "  "},
					encryption: extUnusedEncryption,
					want:       level.vkidAdded("VK ID", "clientID", nil, []string{"email"}, idp.Options{}),
				},
				{
					name: "confidential application with all values trimmed",
					provider: VKIDProvider{
						Name:         " My VK ",
						ClientID:     " clientID ",
						ServiceToken: " token ",
						Scopes:       []string{" email ", "phone"},
						IDPOptions:   extAllOptions(),
					},
					encryption: extTestEncryption,
					want: level.vkidAdded("My VK", "clientID", extSecret("token"),
						[]string{"email", "phone"}, extAllOptions()),
				},
				{
					name: "values at the limits",
					provider: VKIDProvider{
						Name:         extLong(200),
						ClientID:     extLong(200),
						ServiceToken: extLong(500),
						Scopes:       slices.Repeat([]string{extLong(100)}, 20),
					},
					encryption: extTestEncryption,
					want: level.vkidAdded(extLong(200), extLong(200), extSecret(extLong(500)),
						slices.Repeat([]string{extLong(100)}, 20), idp.Options{}),
				},
			}
			for _, tt := range ok {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(), expectPush(tt.want))(t),
						idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
						idpConfigEncryption: tt.encryption(t),
					}
					id, details, err := level.addVKID(c, tt.provider)
					require.NoError(t, err)
					assert.Equal(t, "id1", id)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}
		})
	}
}

func TestCommandSide_UpdateVKIDIDP(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			confidential := func() eventstore.Command {
				return level.vkidAdded("VK ID", "clientID", extSecret("token"), []string{"email"}, idp.Options{})
			}
			public := func() eventstore.Command {
				return level.vkidAdded("VK ID", "clientID", nil, []string{"email"}, idp.Options{})
			}

			t.Run("invalid input", func(t *testing.T) {
				for _, tt := range extInvalidVKIDProviders() {
					t.Run(tt.name, func(t *testing.T) {
						c := &Commands{eventstore: expectEventstore()(t), idpConfigEncryption: extUnusedEncryption(t)}
						_, err := level.updateVKID(c, "id1", tt.provider)
						assert.True(t, extIsInvalidArgument(tt.errID)(err), "got wrong err: %v", err)
					})
				}
				for name, id := range map[string]string{"id missing": "", "id too long": extLong(201)} {
					t.Run(name, func(t *testing.T) {
						c := &Commands{eventstore: expectEventstore()(t), idpConfigEncryption: extUnusedEncryption(t)}
						_, err := level.updateVKID(c, id, VKIDProvider{ClientID: "clientID"})
						assert.True(t, extIsInvalidArgument("EXTIDP-Ci4dK7")(err), "got wrong err: %v", err)
					})
				}
			})

			notFound := map[string][]eventstore.Command{
				"not existing": nil,
				"removed":      {confidential(), level.removed},
				"other type":   {level.yandexAdded("Yandex", "clientID", extSecret("secret"), nil, idp.Options{})},
			}
			for name, events := range notFound {
				t.Run(name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(events...))(t),
						idpConfigEncryption: extUnusedEncryption(t),
					}
					_, err := level.updateVKID(c, "id1", VKIDProvider{ClientID: "clientID", ServiceToken: "other"})
					assert.True(t, extIsNotFound(level.vkidNotFoundID)(err), "got wrong err: %v", err)
				})
			}

			noChange := []struct {
				name     string
				stored   eventstore.Command
				provider VKIDProvider
			}{
				{"no change, empty token is kept", confidential(), VKIDProvider{ClientID: "clientID"}},
				{"no change, blank token is kept", confidential(), VKIDProvider{Name: "VK ID", ClientID: " clientID ", ServiceToken: "  ", Scopes: []string{"email"}}},
				{"no change, remove without a token", public(), VKIDProvider{ClientID: "clientID", RemoveServiceToken: true}},
			}
			for _, tt := range noChange {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(tt.stored))(t),
						idpConfigEncryption: extUnusedEncryption(t),
					}
					details, err := level.updateVKID(c, "id1", tt.provider)
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}

			ok := []struct {
				name       string
				stored     eventstore.Command
				provider   VKIDProvider
				encryption func(*testing.T) crypto.AuthEncryptionAlgorithm
				want       eventstore.Command
			}{
				{
					name:       "empty token is kept",
					stored:     confidential(),
					provider:   VKIDProvider{Name: "renamed", ClientID: "clientID2"},
					encryption: extUnusedEncryption,
					want:       level.vkidChanged(idp.ChangeVKIDName("renamed"), idp.ChangeVKIDClientID("clientID2")),
				},
				{
					name:       "token changed",
					stored:     confidential(),
					provider:   VKIDProvider{ClientID: "clientID", ServiceToken: " newToken "},
					encryption: extTestEncryption,
					want:       level.vkidChanged(idp.ChangeVKIDServiceToken(extSecret("newToken"))),
				},
				{
					name:       "token added to a public application",
					stored:     public(),
					provider:   VKIDProvider{ClientID: "clientID", ServiceToken: "newToken"},
					encryption: extTestEncryption,
					want:       level.vkidChanged(idp.ChangeVKIDServiceToken(extSecret("newToken"))),
				},
				{
					name:       "token removed",
					stored:     confidential(),
					provider:   VKIDProvider{ClientID: "clientID", RemoveServiceToken: true},
					encryption: extUnusedEncryption,
					want:       level.vkidChanged(idp.ChangeVKIDRemoveServiceToken()),
				},
				{
					name:   "everything",
					stored: confidential(),
					provider: VKIDProvider{
						Name:         "renamed",
						ClientID:     "clientID2",
						ServiceToken: "newToken",
						Scopes:       []string{"email", "phone"},
						IDPOptions:   extAllOptions(),
					},
					encryption: extTestEncryption,
					want: level.vkidChanged(
						idp.ChangeVKIDServiceToken(extSecret("newToken")),
						idp.ChangeVKIDName("renamed"),
						idp.ChangeVKIDClientID("clientID2"),
						idp.ChangeVKIDScopes([]string{"email", "phone"}),
						idp.ChangeVKIDOptions(extAllOptionChanges()),
					),
				},
			}
			for _, tt := range ok {
				t.Run(tt.name, func(t *testing.T) {
					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(tt.stored), expectPush(tt.want))(t),
						idpConfigEncryption: tt.encryption(t),
					}
					details, err := level.updateVKID(c, "id1", tt.provider)
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}
		})
	}
}

// TestCommandSide_UpdateYandexVKIDOfOtherOwner proves that the providers of another
// organization or instance cannot be changed or deleted.
func TestCommandSide_UpdateYandexVKIDOfOtherOwner(t *testing.T) {
	tests := []struct {
		name   string
		owner  extIDPLevel
		caller extIDPLevel
	}{
		{"other organization", extOrgLevel("org1"), extOrgLevel("org2")},
		{"other instance", extInstanceLevel("instance1"), extInstanceLevel("instance2")},
		{"organization changes instance provider", extInstanceLevel("instance1"), extOrgLevel("org1")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yandexAdded := tt.owner.yandexAdded("Yandex", "clientID", extSecret("secret"), nil, idp.Options{})
			vkidAdded := tt.owner.vkidAdded("VK ID", "clientID", nil, nil, idp.Options{})

			c := &Commands{eventstore: expectEventstore(extExpectStored(yandexAdded))(t), idpConfigEncryption: extUnusedEncryption(t)}
			_, err := tt.caller.updateYandex(c, "id1", YandexProvider{ClientID: "stolen", ClientSecret: "stolen"})
			assert.True(t, zerrors.IsNotFound(err), "got wrong err: %v", err)

			c = &Commands{eventstore: expectEventstore(extExpectStored(vkidAdded))(t), idpConfigEncryption: extUnusedEncryption(t)}
			_, err = tt.caller.updateVKID(c, "id1", VKIDProvider{ClientID: "stolen", RemoveServiceToken: true})
			assert.True(t, zerrors.IsNotFound(err), "got wrong err: %v", err)

			c = &Commands{eventstore: expectEventstore(extExpectStored(yandexAdded))(t)}
			_, err = tt.caller.deleteIDP(c, "id1")
			assert.True(t, zerrors.IsNotFound(err), "got wrong err: %v", err)
		})
	}
}
