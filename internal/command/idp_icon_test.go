package command

import (
	"context"
	"testing"

	"github.com/muhlemmer/gu"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	id_mock "github.com/zitadel/zitadel/internal/id/mock"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const (
	testIDPIconSVG           = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`
	testIDPIconSVGNormalized = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxIDEiLz4="
)

func testOAuthIDPAddedEvent(icon string, mapping *idp.OAuthFieldMapping) *instance.OAuthIDPAddedEvent {
	event := instance.NewOAuthIDPAddedEvent(context.Background(), &instance.NewAggregate("instance1").Aggregate,
		"id1",
		"name",
		"clientID",
		&crypto.CryptoValue{
			CryptoType: crypto.TypeEncryption,
			Algorithm:  "enc",
			KeyID:      "id",
			Crypted:    []byte("clientSecret"),
		},
		"auth",
		"token",
		"user",
		"idAttribute",
		nil,
		false,
		idp.Options{},
	)
	event.Icon = icon
	event.FieldMapping = mapping
	return event
}

func testOAuthProvider(icon *string, mapping *idp.OAuthFieldMapping) GenericOAuthProvider {
	return GenericOAuthProvider{
		Name:                  "name",
		ClientID:              "clientID",
		ClientSecret:          "clientSecret",
		AuthorizationEndpoint: "auth",
		TokenEndpoint:         "token",
		UserEndpoint:          "user",
		IDAttribute:           "idAttribute",
		Icon:                  icon,
		FieldMapping:          mapping,
	}
}

func testOAuthChangedEvent(changes ...idp.OAuthIDPChanges) eventstore.Command {
	event, _ := instance.NewOAuthIDPChangedEvent(context.Background(), &instance.NewAggregate("instance1").Aggregate, "id1", changes)
	return event
}

func TestCommandSide_AddInstanceGenericOAuthProvider_IconFieldMapping(t *testing.T) {
	ctx := authz.WithInstanceID(context.Background(), "instance1")
	mapping := &idp.OAuthFieldMapping{
		Email:      []string{"default_email", "emails.0"},
		GivenName:  []string{"first_name"},
		FamilyName: []string{"last_name"},
	}
	tests := []struct {
		name       string
		eventstore func(*testing.T) *eventstore.Eventstore
		provider   GenericOAuthProvider
		wantErr    func(error) bool
	}{
		{
			name: "icon normalized and mapping stored",
			eventstore: expectEventstore(
				expectFilter(),
				expectPush(testOAuthIDPAddedEvent(testIDPIconSVGNormalized, mapping)),
			),
			provider: testOAuthProvider(gu.Ptr(testIDPIconSVG), &idp.OAuthFieldMapping{
				Email:      []string{" default_email ", "emails.0"},
				GivenName:  []string{"first_name"},
				FamilyName: []string{"last_name"},
			}),
		},
		{
			name: "empty icon and mapping are not stored",
			eventstore: expectEventstore(
				expectFilter(),
				expectPush(testOAuthIDPAddedEvent("", nil)),
			),
			provider: testOAuthProvider(gu.Ptr(""), &idp.OAuthFieldMapping{}),
		},
		{
			name:       "url icon rejected",
			eventstore: expectEventstore(),
			provider:   testOAuthProvider(gu.Ptr("https://example.com/icon.svg"), nil),
			wantErr:    zerrors.IsErrorInvalidArgument,
		},
		{
			name:       "too many mapping paths rejected",
			eventstore: expectEventstore(),
			provider: testOAuthProvider(nil, &idp.OAuthFieldMapping{
				Email: []string{"a", "b", "c", "d", "e", "f"},
			}),
			wantErr: zerrors.IsErrorInvalidArgument,
		},
		{
			name:       "email verified with multiple email paths rejected",
			eventstore: expectEventstore(),
			provider: testOAuthProvider(nil, &idp.OAuthFieldMapping{
				Email:         []string{"default_email", "emails.0"},
				EmailVerified: []string{"email_verified"},
			}),
			wantErr: zerrors.IsErrorInvalidArgument,
		},
		{
			name:       "empty mapping path rejected",
			eventstore: expectEventstore(),
			provider: testOAuthProvider(nil, &idp.OAuthFieldMapping{
				Email: []string{" "},
			}),
			wantErr: zerrors.IsErrorInvalidArgument,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Commands{
				eventstore:          tt.eventstore(t),
				idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
				idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
			}
			id, details, err := c.AddInstanceGenericOAuthProvider(ctx, tt.provider)
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.True(t, tt.wantErr(err), "unexpected error: %v", err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "id1", id)
			assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: "instance1"}, details)
		})
	}
}

func TestCommandSide_UpdateInstanceGenericOAuthProvider_IconFieldMapping(t *testing.T) {
	ctx := authz.WithInstanceID(context.Background(), "instance1")
	mapping := &idp.OAuthFieldMapping{Email: []string{"default_email"}}
	tests := []struct {
		name       string
		eventstore func(*testing.T) *eventstore.Eventstore
		provider   GenericOAuthProvider
	}{
		{
			name: "nil keeps icon and mapping",
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOAuthIDPAddedEvent(testIDPIconSVGNormalized, mapping))),
			),
			provider: testOAuthProvider(nil, nil),
		},
		{
			name: "same icon and mapping are no change",
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOAuthIDPAddedEvent(testIDPIconSVGNormalized, mapping))),
			),
			provider: testOAuthProvider(gu.Ptr(testIDPIconSVG), &idp.OAuthFieldMapping{Email: []string{"default_email"}}),
		},
		{
			name: "set icon and mapping",
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOAuthIDPAddedEvent("", nil))),
				expectPush(testOAuthChangedEvent(
					idp.ChangeOAuthIcon(testIDPIconSVGNormalized),
					idp.ChangeOAuthFieldMapping(mapping),
				)),
			),
			provider: testOAuthProvider(gu.Ptr(testIDPIconSVG), mapping),
		},
		{
			name: "empty values clear icon and mapping",
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOAuthIDPAddedEvent(testIDPIconSVGNormalized, mapping))),
				expectPush(testOAuthChangedEvent(
					idp.ChangeOAuthIcon(""),
					idp.ChangeOAuthFieldMapping(nil),
				)),
			),
			provider: testOAuthProvider(gu.Ptr(""), &idp.OAuthFieldMapping{}),
		},
		{
			name: "cleared icon stays cleared",
			eventstore: expectEventstore(
				expectFilter(
					eventFromEventPusher(testOAuthIDPAddedEvent(testIDPIconSVGNormalized, mapping)),
					eventFromEventPusher(testOAuthChangedEvent(idp.ChangeOAuthIcon(""), idp.ChangeOAuthFieldMapping(nil))),
				),
			),
			provider: testOAuthProvider(gu.Ptr(""), &idp.OAuthFieldMapping{}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Commands{
				eventstore:          tt.eventstore(t),
				idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
			}
			provider := tt.provider
			// an empty secret keeps the current one
			provider.ClientSecret = ""
			details, err := c.UpdateInstanceGenericOAuthProvider(ctx, "id1", provider)
			require.NoError(t, err)
			assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: "instance1"}, details)
		})
	}
}

func testOIDCIDPAddedEvent(icon string) *instance.OIDCIDPAddedEvent {
	event := instance.NewOIDCIDPAddedEvent(context.Background(), &instance.NewAggregate("instance1").Aggregate,
		"id1",
		"name",
		"issuer",
		"clientID",
		&crypto.CryptoValue{
			CryptoType: crypto.TypeEncryption,
			Algorithm:  "enc",
			KeyID:      "id",
			Crypted:    []byte("clientSecret"),
		},
		nil,
		false,
		false,
		idp.Options{},
	)
	event.Icon = icon
	return event
}

func TestCommandSide_InstanceGenericOIDCProvider_Icon(t *testing.T) {
	ctx := authz.WithInstanceID(context.Background(), "instance1")
	provider := func(icon *string, secret string) GenericOIDCProvider {
		return GenericOIDCProvider{
			Name:         "name",
			Issuer:       "issuer",
			ClientID:     "clientID",
			ClientSecret: secret,
			Icon:         icon,
		}
	}
	t.Run("add normalizes icon", func(t *testing.T) {
		c := &Commands{
			eventstore: expectEventstore(
				expectFilter(),
				expectPush(testOIDCIDPAddedEvent(testIDPIconSVGNormalized)),
			)(t),
			idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
			idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
		}
		_, _, err := c.AddInstanceGenericOIDCProvider(ctx, provider(gu.Ptr(testIDPIconSVG), "clientSecret"))
		require.NoError(t, err)
	})
	t.Run("add rejects unsafe svg", func(t *testing.T) {
		c := &Commands{
			eventstore:          expectEventstore()(t),
			idGenerator:         id_mock.NewIDGeneratorExpectIDs(t, "id1"),
			idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
		}
		_, _, err := c.AddInstanceGenericOIDCProvider(ctx, provider(gu.Ptr(`<svg onload="alert(1)"/>`), "clientSecret"))
		assert.True(t, zerrors.IsErrorInvalidArgument(err), "unexpected error: %v", err)
	})
	t.Run("update clears icon", func(t *testing.T) {
		c := &Commands{
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOIDCIDPAddedEvent(testIDPIconSVGNormalized))),
				expectPush(func() eventstore.Command {
					event, _ := instance.NewOIDCIDPChangedEvent(ctx, &instance.NewAggregate("instance1").Aggregate, "id1",
						[]idp.OIDCIDPChanges{idp.ChangeOIDCIcon("")})
					return event
				}()),
			)(t),
			idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
		}
		_, err := c.UpdateInstanceGenericOIDCProvider(ctx, "id1", provider(gu.Ptr(""), ""))
		require.NoError(t, err)
	})
	t.Run("update keeps icon on nil", func(t *testing.T) {
		c := &Commands{
			eventstore: expectEventstore(
				expectFilter(eventFromEventPusher(testOIDCIDPAddedEvent(testIDPIconSVGNormalized))),
			)(t),
			idpConfigEncryption: crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)),
		}
		_, err := c.UpdateInstanceGenericOIDCProvider(ctx, "id1", provider(nil, ""))
		require.NoError(t, err)
	})
}

func Test_normalizeOAuthFieldMapping(t *testing.T) {
	got, err := normalizeOAuthFieldMapping(&idp.OAuthFieldMapping{
		Email:       []string{" email ", "emails.0"},
		DisplayName: nil,
	})
	require.NoError(t, err)
	assert.Equal(t, &idp.OAuthFieldMapping{Email: []string{"email", "emails.0"}}, got)

	got, err = normalizeOAuthFieldMapping(nil)
	require.NoError(t, err)
	assert.Nil(t, got)

	_, err = normalizeOAuthFieldMapping(&idp.OAuthFieldMapping{Phone: []string{string(make([]byte, 201))}})
	assert.True(t, zerrors.IsErrorInvalidArgument(err))

	// email_verified must describe the single mapped email
	got, err = normalizeOAuthFieldMapping(&idp.OAuthFieldMapping{Email: []string{"user.email"}, EmailVerified: []string{"user.email_verified", "verified"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"user.email_verified", "verified"}, got.EmailVerified)
	_, err = normalizeOAuthFieldMapping(&idp.OAuthFieldMapping{Email: []string{"default_email", "emails.0"}, EmailVerified: []string{"verified"}})
	assert.True(t, zerrors.IsErrorInvalidArgument(err))
	_, err = normalizeOAuthFieldMapping(&idp.OAuthFieldMapping{EmailVerified: []string{"verified"}})
	require.NoError(t, err)
}
