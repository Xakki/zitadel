package query

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v3_domain "github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// extIDPTemplateRow builds a result row of a provider without a row in any upstream sub table.
// The config of the fork sub table is the last of the columns, the count of a list is appended by [mockQueries].
func extIDPTemplateRow(columns int, id string, idpType domain.IDPType, config driver.Value) []driver.Value {
	row := make([]driver.Value, columns)
	copy(row, []driver.Value{
		id,
		"ro",
		testNow,
		testNow,
		uint64(20211109),
		domain.IDPStateActive,
		"idp-name",
		idpType,
		domain.IdentityProviderTypeOrg,
		true,
		true,
		true,
		true,
		domain.AutoLinkingOptionUsername,
		false, // assume_email_verified
		nil,   // icon
	})
	row[columns-1] = config
	return row
}

func extIDPTemplate(id string, idpType domain.IDPType) *IDPTemplate {
	return &IDPTemplate{
		CreationDate:      testNow,
		ChangeDate:        testNow,
		Sequence:          20211109,
		ResourceOwner:     "ro",
		ID:                id,
		State:             domain.IDPStateActive,
		Name:              "idp-name",
		Type:              idpType,
		OwnerType:         domain.IdentityProviderTypeOrg,
		IsCreationAllowed: true,
		IsLinkingAllowed:  true,
		IsAutoCreation:    true,
		IsAutoUpdate:      true,
		AutoLinking:       domain.AutoLinkingOptionUsername,
	}
}

func Test_IDPTemplateExtPrepares(t *testing.T) {
	const (
		secretJSON         = `{"CryptoType":0,"Algorithm":"RSA-265","KeyID":"key-id","Crypted":"c2VjcmV0"}`
		yandexConfig       = `{"clientId":"yandex-client","clientSecret":` + secretJSON + `,"scopes":["login:email","login:info"]}`
		yandexLegacyConfig = `{"clientId":"yandex-client","clientSecret":` + secretJSON + `,"legacyIdAttribute":"psuid"}`
		vkidConfig         = `{"clientId":"vk-client","serviceToken":` + secretJSON + `,"scopes":["email"]}`
		vkidPublicConfig   = `{"clientId":"vk-client","scopes":["email"]}`
	)
	// the secrets stay encrypted
	secret := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "RSA-265", KeyID: "key-id", Crypted: []byte("secret")}

	yandex := func(id string) *IDPTemplate {
		template := extIDPTemplate(id, domain.IDPTypeYandex)
		template.YandexIDPTemplate = &YandexIDPTemplate{
			IDPID:        id,
			ClientID:     "yandex-client",
			ClientSecret: secret,
			Scopes:       database.TextArray[string]{"login:email", "login:info"},
		}
		return template
	}
	vkid := func(id string) *IDPTemplate {
		template := extIDPTemplate(id, domain.IDPTypeVKID)
		template.VKIDIDPTemplate = &VKIDIDPTemplate{
			IDPID:        id,
			ClientID:     "vk-client",
			ServiceToken: secret,
			Scopes:       database.TextArray[string]{"email"},
		}
		return template
	}
	vkidPublic := vkid("vk-public")
	vkidPublic.VKIDIDPTemplate.ServiceToken = nil
	yandexLegacy := extIDPTemplate("legacy", domain.IDPTypeYandex)
	yandexLegacy.YandexIDPTemplate = &YandexIDPTemplate{
		IDPID:             "legacy",
		ClientID:          "yandex-client",
		ClientSecret:      secret,
		LegacyIDAttribute: "psuid",
	}

	byID := func(row []driver.Value) sqlExpectation {
		return mockQuery(regexp.QuoteMeta(idpTemplateQuery), idpTemplateCols, row)
	}
	list := func(rows ...[]driver.Value) sqlExpectation {
		return mockQueries(regexp.QuoteMeta(idpTemplatesQuery), idpTemplatesCols, rows)
	}
	row := func(id string, idpType domain.IDPType, config driver.Value) []driver.Value {
		return extIDPTemplateRow(len(idpTemplateCols), id, idpType, config)
	}
	listRow := func(id string, idpType domain.IDPType, config driver.Value) []driver.Value {
		return extIDPTemplateRow(len(idpTemplatesCols)-1, id, idpType, config)
	}
	isInternal := func(err error) (error, bool) {
		if !zerrors.IsInternal(err) {
			return fmt.Errorf("err should be an internal error, got: %w", err), false
		}
		return nil, true
	}

	tests := []struct {
		name    string
		prepare any
		sql     sqlExpectation
		err     checkErr
		object  any
	}{
		{
			name:    "by id yandex",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("yandex", domain.IDPTypeYandex, []byte(yandexConfig))),
			object:  yandex("yandex"),
		},
		{
			name:    "by id migrated yandex with legacy ID attribute",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("legacy", domain.IDPTypeYandex, []byte(yandexLegacyConfig))),
			object:  yandexLegacy,
		},
		{
			name:    "by id vkid",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("vk", domain.IDPTypeVKID, []byte(vkidConfig))),
			object:  vkid("vk"),
		},
		{
			name:    "by id public vkid has no service token",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("vk-public", domain.IDPTypeVKID, []byte(vkidPublicConfig))),
			object:  vkidPublic,
		},
		{
			name:    "by id ext type without sub table row",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("yandex", domain.IDPTypeYandex, nil)),
			object:  extIDPTemplate("yandex", domain.IDPTypeYandex),
		},
		{
			name:    "by id invalid config",
			prepare: prepareIDPTemplateByIDQuery,
			sql:     byID(row("yandex", domain.IDPTypeYandex, []byte(`{"clientId":1}`))),
			err:     isInternal,
			object:  (*IDPTemplate)(nil),
		},
		{
			name:    "list of fork providers and an upstream provider",
			prepare: prepareIDPTemplatesQuery,
			sql: list(
				listRow("yandex", domain.IDPTypeYandex, []byte(yandexConfig)),
				listRow("vk", domain.IDPTypeVKID, []byte(vkidConfig)),
				listRow("google", domain.IDPTypeGoogle, nil),
				// the config of one row must not leak into the following rows
				listRow("yandex-2", domain.IDPTypeYandex, []byte(yandexConfig)),
				listRow("vk-public", domain.IDPTypeVKID, []byte(vkidPublicConfig)),
			),
			object: &IDPTemplates{
				SearchResponse: SearchResponse{Count: 5},
				Templates: []*IDPTemplate{
					yandex("yandex"),
					vkid("vk"),
					extIDPTemplate("google", domain.IDPTypeGoogle),
					yandex("yandex-2"),
					vkidPublic,
				},
			},
		},
		{
			name:    "list invalid config",
			prepare: prepareIDPTemplatesQuery,
			sql:     list(listRow("vk", domain.IDPTypeVKID, []byte(`[]`))),
			err:     isInternal,
			object:  (*IDPTemplates)(nil),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertPrepare(t, tt.prepare, tt.object, tt.sql, tt.err)
		})
	}
}

// The config of the sub table must never change an upstream provider, not even a stray one.
func Test_scanExtTemplate_upstreamTypes(t *testing.T) {
	for idpType := domain.IDPTypeUnspecified; idpType <= domain.IDPTypeZitadel; idpType++ {
		for _, raw := range [][]byte{nil, {}, []byte(`{"clientId":"client"}`), []byte(`not json`)} {
			template := &IDPTemplate{ID: "id", Type: idpType}
			require.NoError(t, scanExtTemplate(template, raw))
			assert.Equal(t, &IDPTemplate{ID: "id", Type: idpType}, template)
		}
	}
}

// The sub table row which the projection writes for a migrated generic OAuth provider,
// see the expected statements of its reducer test, is read as Yandex ID provider.
func Test_scanExtTemplate_migratedYandex(t *testing.T) {
	template := &IDPTemplate{ID: "idp-id", Type: domain.IDPTypeYandex}
	require.NoError(t, scanExtTemplate(template, []byte(`{"clientId":"client-id","clientSecret":{"CryptoType":0,"Algorithm":"RSA-265","KeyID":"key-id","Crypted":"c2VjcmV0"},"scopes":["login:email"]}`)))
	assert.Equal(t, &YandexIDPTemplate{
		IDPID:        "idp-id",
		ClientID:     "client-id",
		ClientSecret: &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "RSA-265", KeyID: "key-id", Crypted: []byte("secret")},
		Scopes:       database.TextArray[string]{"login:email"},
	}, template.YandexIDPTemplate)
	assert.Nil(t, template.OAuthIDPTemplate)
}

// The projection writes the payloads of the backend, which the query reads.
func Test_scanExtTemplate_payloads(t *testing.T) {
	secret := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "alg", KeyID: "key", Crypted: []byte("encrypted")}

	t.Run("yandex", func(t *testing.T) {
		raw, err := json.Marshal(v3_domain.Yandex{ClientID: "client", ClientSecret: secret, Scopes: []string{"scope"}, LegacyIDAttribute: "login"})
		require.NoError(t, err)
		template := &IDPTemplate{ID: "id", Type: domain.IDPTypeYandex}
		require.NoError(t, scanExtTemplate(template, raw))
		assert.Equal(t, &YandexIDPTemplate{IDPID: "id", ClientID: "client", ClientSecret: secret, Scopes: database.TextArray[string]{"scope"}, LegacyIDAttribute: "login"}, template.YandexIDPTemplate)
		assert.Nil(t, template.VKIDIDPTemplate)
	})
	t.Run("vkid", func(t *testing.T) {
		raw, err := json.Marshal(v3_domain.VKID{ClientID: "client", ServiceToken: secret, Scopes: []string{"scope"}})
		require.NoError(t, err)
		template := &IDPTemplate{ID: "id", Type: domain.IDPTypeVKID}
		require.NoError(t, scanExtTemplate(template, raw))
		assert.Equal(t, &VKIDIDPTemplate{IDPID: "id", ClientID: "client", ServiceToken: secret, Scopes: database.TextArray[string]{"scope"}}, template.VKIDIDPTemplate)
		assert.Nil(t, template.YandexIDPTemplate)
	})
}
