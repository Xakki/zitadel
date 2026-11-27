package domain

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExtIDPType(t *testing.T) {
	tests := []struct {
		name        string
		idpType     IDPType
		value       int32
		cssClass    string
		displayName string
	}{
		{name: "Yandex", idpType: IDPTypeYandex, value: 200, cssClass: "yandex", displayName: "Yandex"},
		{name: "VK ID", idpType: IDPTypeVKID, value: 201, cssClass: "vkid", displayName: "VK ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// the value is persisted in events and projections
			assert.Equal(t, tt.value, int32(tt.idpType))
			assert.True(t, IsExtIDPType(tt.idpType))
			assert.Equal(t, tt.cssClass, tt.idpType.GetCSSClass())
			assert.Equal(t, tt.displayName, tt.idpType.DisplayName())
			assert.Equal(t, tt.displayName, IDPName("", tt.idpType))
			assert.Equal(t, "custom", IDPName("custom", tt.idpType))
			assert.False(t, tt.idpType.IsSignInButton())
		})
	}
}

func TestExtIDPType_upstreamTypes(t *testing.T) {
	// the fork must not shift the upstream sequence
	assert.Equal(t, IDPType(13), IDPTypeZitadel)
	for idpType := IDPTypeUnspecified; idpType <= IDPTypeZitadel; idpType++ {
		assert.Falsef(t, IsExtIDPType(idpType), "type %d", idpType)
		assert.Emptyf(t, extCSSClass(idpType), "type %d", idpType)
		assert.Emptyf(t, extDisplayName(idpType), "type %d", idpType)
	}
	for _, idpType := range []IDPType{199, 202} {
		assert.Falsef(t, IsExtIDPType(idpType), "type %d", idpType)
		assert.Emptyf(t, idpType.GetCSSClass(), "type %d", idpType)
	}
}
