package settings

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/pkg/grpc/settings/v2"
)

// Upstream types are covered by Test_idpTypeToPb.
func Test_identityProvidersToPb_extProviders(t *testing.T) {
	got := identityProvidersToPb([]*query.IDPLoginPolicyLink{
		{IDPID: "1", IDPType: domain.IDPTypeYandex, IsLinkingAllowed: true},
		{IDPID: "2", IDPType: domain.IDPTypeVKID, IDPName: "VK", AssumeEmailVerified: true},
	})
	require.Len(t, got, 2)

	assert.Equal(t, settings.IdentityProviderType_IDENTITY_PROVIDER_TYPE_YANDEX, got[0].GetType())
	assert.EqualValues(t, 200, got[0].GetType())
	assert.Equal(t, "Yandex", got[0].GetName(), "the display name of the type is the default name")
	assert.True(t, got[0].GetOptions().GetIsLinkingAllowed())
	assert.Empty(t, got[0].GetIcon())

	assert.Equal(t, settings.IdentityProviderType_IDENTITY_PROVIDER_TYPE_VKID, got[1].GetType())
	assert.EqualValues(t, 201, got[1].GetType())
	assert.Equal(t, "VK", got[1].GetName())
	assert.True(t, got[1].GetOptions().GetAssumeEmailVerified())
	assert.Equal(t, settings.IdentityProviderType_IDENTITY_PROVIDER_TYPE_UNSPECIFIED, idpTypeToPb(domain.IDPType(199)))
}
