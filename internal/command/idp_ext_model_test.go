package command

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	providers "github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/repository/idp"
)

// extReduce stores the events, then reads them back through the query and the mappers of the write model.
func extReduce(t *testing.T, writeModel eventstore.QueryReducer, stored ...eventstore.Command) {
	t.Helper()
	es := expectEventstore(extExpectStored(stored...))(t)
	events, err := es.Filter(context.Background(), writeModel.Query()) //nolint:staticcheck
	require.NoError(t, err)
	writeModel.AppendEvents(events...)
	require.NoError(t, writeModel.Reduce())
}

func TestYandexWriteModel_Reduce(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			all, err := level.idType(domain.IDPTypeYandex)
			require.NoError(t, err)

			extReduce(t, all,
				level.yandexAdded("Yandex", "clientID", extSecret("secret"), []string{"login:email"}, idp.Options{}),
				level.yandexChanged(idp.ChangeYandexClientID("clientID2"), idp.ChangeYandexOptions(extAllOptionChanges())),
			)
			assert.Equal(t, extAllOptions(), all.GetProviderOptions())

			provider, err := all.ToProvider("https://auth.example.com/callback", extTestEncryption(t), http.DefaultClient)
			require.NoError(t, err)
			require.IsType(t, &yandex.Provider{}, provider)
			config := provider.(*yandex.Provider).OAuthConfig()
			assert.Equal(t, "clientID2", config.ClientID)
			assert.Equal(t, "secret", config.ClientSecret, "the change without a secret keeps the secret")
			assert.Equal(t, []string{"login:email"}, config.Scopes)
			assert.True(t, provider.IsCreationAllowed())
			assert.True(t, provider.IsLinkingAllowed())
			assert.True(t, provider.IsAutoCreation())
			assert.True(t, provider.IsAutoUpdate())
		})
	}
}

func TestVKIDWriteModel_ServiceToken(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			added := level.vkidAdded("VK ID", "clientID", extSecret("token"), []string{"email"}, idp.Options{})
			tests := []struct {
				name      string
				changes   []eventstore.Command
				wantToken string
			}{
				{name: "added", wantToken: "token"},
				{name: "kept by another change", changes: []eventstore.Command{level.vkidChanged(idp.ChangeVKIDName("renamed"))}, wantToken: "token"},
				{name: "changed", changes: []eventstore.Command{level.vkidChanged(idp.ChangeVKIDServiceToken(extSecret("newToken")))}, wantToken: "newToken"},
				{name: "removed", changes: []eventstore.Command{level.vkidChanged(idp.ChangeVKIDRemoveServiceToken())}},
				{
					name: "set again after the removal",
					changes: []eventstore.Command{
						level.vkidChanged(idp.ChangeVKIDRemoveServiceToken()),
						level.vkidChanged(idp.ChangeVKIDServiceToken(extSecret("again"))),
					},
					wantToken: "again",
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					all, err := level.idType(domain.IDPTypeVKID)
					require.NoError(t, err)
					extReduce(t, all, append([]eventstore.Command{added}, tt.changes...)...)

					tokenForm, user := extSignInWithVKID(t, all)
					assert.Equal(t, tt.wantToken, tokenForm.Get("service_token"))
					assert.Equal(t, tt.wantToken != "", tokenForm.Has("service_token"))
					assert.False(t, user.IsEmailVerified(), "the email of VK ID is not trusted")
				})
			}
		})
	}
}

type extRoundTripper func(*http.Request) (*http.Response, error)

func (f extRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// extSignInWithVKID runs a sign in against a fake VK ID and returns the form of the token request and the user.
func extSignInWithVKID(t *testing.T, writeModel *AllIDPWriteModel) (url.Values, providers.User) {
	t.Helper()
	var tokenForm url.Values
	client := &http.Client{Transport: extRoundTripper(func(r *http.Request) (*http.Response, error) {
		require.NoError(t, r.ParseForm())
		body := `{"user":{"user_id":"1","email":"user@example.com","verified":true}}`
		if r.URL.Path == "/oauth2/auth" {
			tokenForm = r.PostForm
			body = `{"access_token":"access","token_type":"Bearer","expires_in":3600}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}

	provider, err := writeModel.ToProvider("https://auth.example.com/callback", extTestEncryption(t), client)
	require.NoError(t, err)
	require.IsType(t, &vkid.Provider{}, provider)
	started, err := provider.BeginAuth(context.Background(), "123456")
	require.NoError(t, err)
	auth, err := started.GetAuth(context.Background())
	require.NoError(t, err)
	authURL, err := url.Parse(auth.(*providers.RedirectAuth).RedirectURL)
	require.NoError(t, err)

	session, err := provider.(providers.CallbackSessionProvider).CallbackSession(
		"code",
		url.Values{"state": {authURL.Query().Get("state")}, "device_id": {"device"}},
		started.PersistentParameters(),
	)
	require.NoError(t, err)
	user, err := session.FetchUser(context.Background())
	require.NoError(t, err)
	return tokenForm, user
}

func TestYandexVKIDWriteModel_ToProviderDecryptionFails(t *testing.T) {
	foreignKey := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "unknown", Crypted: []byte("value")}

	provider, err := (&YandexIDPWriteModel{ClientID: "clientID", ClientSecret: foreignKey}).
		ToProvider("https://auth.example.com/callback", extTestEncryption(t), http.DefaultClient)
	require.Error(t, err)
	assert.True(t, provider == nil, "the provider must be a nil interface")

	provider, err = (&VKIDIDPWriteModel{ClientID: "clientID", ServiceToken: foreignKey}).
		ToProvider("https://auth.example.com/callback", extTestEncryption(t), http.DefaultClient)
	require.Error(t, err)
	assert.True(t, provider == nil, "the provider must be a nil interface")
}

// TestCommandSide_YandexVKIDTypeAndProvider covers the lookup of a provider by its ID only,
// as used to start and finish a sign in.
func TestCommandSide_YandexVKIDTypeAndProvider(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			tests := []struct {
				name     string
				added    eventstore.Command
				wantType domain.IDPType
				want     providers.Provider
			}{
				{
					name:     "yandex",
					added:    level.yandexAdded("Yandex", "clientID", extSecret("secret"), nil, idp.Options{AssumeEmailVerified: true}),
					wantType: 200,
					want:     &yandex.Provider{},
				},
				{
					name:     "vkid",
					added:    level.vkidAdded("VK ID", "clientID", nil, []string{"email"}, idp.Options{AssumeEmailVerified: true}),
					wantType: 201,
					want:     &vkid.Provider{},
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					typeModel := NewIDPTypeWriteModel("id1")
					extReduce(t, typeModel, tt.added)
					assert.Equal(t, tt.wantType, typeModel.Type)
					assert.Equal(t, domain.IDPStateActive, typeModel.State)
					assert.Equal(t, level.resourceOwner, typeModel.ResourceOwner)

					exists, err := ExistsIDP(context.Background(), expectEventstore(extExpectStored(tt.added))(t).Filter, "id1") //nolint:staticcheck
					require.NoError(t, err)
					assert.True(t, exists)

					c := &Commands{
						eventstore:          expectEventstore(extExpectStored(tt.added), extExpectStored(tt.added))(t),
						idpConfigEncryption: extTestEncryption(t),
						httpClient:          http.DefaultClient,
					}
					provider, options, err := c.GetProviderWithOptions(level.ctx, "id1", "https://auth.example.com/callback", "")
					require.NoError(t, err)
					assert.IsType(t, tt.want, provider)
					assert.Equal(t, idp.Options{AssumeEmailVerified: true}, options)

					removed := NewIDPTypeWriteModel("id1")
					extReduce(t, removed, tt.added, level.removed)
					assert.Equal(t, domain.IDPStateRemoved, removed.State)
					assert.Equal(t, domain.IDPTypeUnspecified, removed.Type)
				})
			}
		})
	}
}

// TestCommandSide_DeleteYandexVKIDIDP covers the removal write model, which is also used
// to add a provider to a login policy and to link a user to it.
func TestCommandSide_DeleteYandexVKIDIDP(t *testing.T) {
	for _, level := range extIDPLevels() {
		t.Run(level.name, func(t *testing.T) {
			providersAdded := map[string]eventstore.Command{
				"yandex": level.yandexAdded("Yandex", "clientID", extSecret("secret"), nil, idp.Options{}),
				"vkid":   level.vkidAdded("VK ID", "clientID", nil, nil, idp.Options{}),
			}
			for name, added := range providersAdded {
				t.Run(name, func(t *testing.T) {
					c := &Commands{eventstore: expectEventstore(extExpectStored(added))(t)}
					exists, err := level.existsIDP(c, "id1")
					require.NoError(t, err)
					assert.True(t, exists)

					lookups := []expect{extExpectStored(added)}
					if level.name == "instance" {
						// the organization is queried first and has no events, then the instance
						lookups = append(lookups, extExpectStored(added))
					}
					c = &Commands{eventstore: expectEventstore(lookups...)(t)}
					exists, err = ExistsIDPOnOrgOrInstance(level.ctx, c.eventstore.Filter, "instance1", "org1", "id1") //nolint:staticcheck
					require.NoError(t, err)
					assert.True(t, exists)

					c = &Commands{eventstore: expectEventstore(extExpectStored(added), expectPush(level.removed))(t)}
					details, err := level.deleteIDP(c, "id1")
					require.NoError(t, err)
					assertObjectDetails(t, &domain.ObjectDetails{ResourceOwner: level.resourceOwner}, details)
				})
			}
		})
	}
}
