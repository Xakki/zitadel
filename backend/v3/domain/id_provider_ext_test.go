package domain

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
)

func TestIDPType_ext(t *testing.T) {
	tests := []struct {
		idpType IDPType
		value   uint8
		name    string
		v1Type  domain.IDPType
	}{
		{idpType: IDPTypeYandex, value: 200, name: "yandex", v1Type: domain.IDPTypeYandex},
		{idpType: IDPTypeVKID, value: 201, name: "vkid", v1Type: domain.IDPTypeVKID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.value, uint8(tt.idpType))
			assert.Equal(t, int32(tt.v1Type), int32(tt.idpType))

			assert.Equal(t, tt.name, tt.idpType.String())
			for _, s := range []string{tt.name, strings.ToUpper(tt.name), tt.idpType.String()} {
				got, err := IDPTypeString(s)
				require.NoError(t, err)
				assert.Equal(t, tt.idpType, got)
			}
			assert.True(t, tt.idpType.IsAIDPType())
			assert.Contains(t, IDPTypeValues(), tt.idpType)
			assert.Contains(t, IDPTypeStrings(), tt.name)
		})
	}
}

func TestIDPType_roundTrip(t *testing.T) {
	require.Len(t, IDPTypeValues(), len(IDPTypeStrings()))
	for _, idpType := range IDPTypeValues() {
		got, err := IDPTypeString(idpType.String())
		require.NoError(t, err)
		assert.Equal(t, idpType, got)
	}
	// upstream names are unchanged
	assert.Equal(t, "oidc", IDPTypeOIDC.String())
	assert.Equal(t, "apple", IDPTypeApple.String())
	// values next to the fork values are not part of the enum
	for _, idpType := range []IDPType{0, 13, 199, 202, 255} {
		assert.Falsef(t, idpType.IsAIDPType(), "type %d", idpType)
	}
	assert.Equal(t, "IDPType(13)", IDPType(13).String())
	assert.Equal(t, "IDPType(202)", IDPType(202).String())
}

func TestExtIDPPayloads_JSON(t *testing.T) {
	secret := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte("secret")}
	jsonKeys := func(t *testing.T, payload any) []string {
		data, err := json.Marshal(payload)
		require.NoError(t, err)
		fields := make(map[string]any)
		require.NoError(t, json.Unmarshal(data, &fields))
		keys := make([]string, 0, len(fields))
		for key := range fields {
			keys = append(keys, key)
		}
		return keys
	}

	t.Run("Yandex", func(t *testing.T) {
		assert.ElementsMatch(t, []string{"clientId", "clientSecret"}, jsonKeys(t, Yandex{ClientID: "client", ClientSecret: secret}))
		full := Yandex{ClientID: "client", ClientSecret: secret, Scopes: []string{"login:email"}, LegacyIDAttribute: "psuid"}
		assert.ElementsMatch(t, []string{"clientId", "clientSecret", "scopes", "legacyIdAttribute"}, jsonKeys(t, full))
	})
	t.Run("VK ID", func(t *testing.T) {
		// a public application has no service token
		assert.ElementsMatch(t, []string{"clientId"}, jsonKeys(t, VKID{ClientID: "client"}))
		full := VKID{ClientID: "client", ServiceToken: secret, Scopes: []string{"email"}}
		assert.ElementsMatch(t, []string{"clientId", "serviceToken", "scopes"}, jsonKeys(t, full))
	})
}
