package idp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
	idp_pb "github.com/zitadel/zitadel/pkg/grpc/idp/v2"
)

func Test_idpTypeToPb_extProviders(t *testing.T) {
	assert.Equal(t, idp_pb.IDPType_IDP_TYPE_YANDEX, idpTypeToPb(domain.IDPTypeYandex))
	assert.Equal(t, idp_pb.IDPType_IDP_TYPE_VKID, idpTypeToPb(domain.IDPTypeVKID))
	assert.EqualValues(t, 200, idpTypeToPb(domain.IDPTypeYandex))
	assert.EqualValues(t, 201, idpTypeToPb(domain.IDPTypeVKID))
	// upstream types keep their mapping
	for idpType, want := range map[domain.IDPType]idp_pb.IDPType{
		domain.IDPTypeUnspecified:      idp_pb.IDPType_IDP_TYPE_UNSPECIFIED,
		domain.IDPTypeOIDC:             idp_pb.IDPType_IDP_TYPE_OIDC,
		domain.IDPTypeJWT:              idp_pb.IDPType_IDP_TYPE_JWT,
		domain.IDPTypeOAuth:            idp_pb.IDPType_IDP_TYPE_OAUTH,
		domain.IDPTypeLDAP:             idp_pb.IDPType_IDP_TYPE_LDAP,
		domain.IDPTypeAzureAD:          idp_pb.IDPType_IDP_TYPE_AZURE_AD,
		domain.IDPTypeGitHub:           idp_pb.IDPType_IDP_TYPE_GITHUB,
		domain.IDPTypeGitHubEnterprise: idp_pb.IDPType_IDP_TYPE_GITHUB_ES,
		domain.IDPTypeGitLab:           idp_pb.IDPType_IDP_TYPE_GITLAB,
		domain.IDPTypeGitLabSelfHosted: idp_pb.IDPType_IDP_TYPE_GITLAB_SELF_HOSTED,
		domain.IDPTypeGoogle:           idp_pb.IDPType_IDP_TYPE_GOOGLE,
		domain.IDPTypeApple:            idp_pb.IDPType_IDP_TYPE_APPLE,
		domain.IDPTypeSAML:             idp_pb.IDPType_IDP_TYPE_SAML,
		domain.IDPTypeZitadel:          idp_pb.IDPType_IDP_TYPE_ZITADEL,
	} {
		assert.Equal(t, want, idpTypeToPb(idpType), "type %d", idpType)
	}
	assert.Equal(t, idp_pb.IDPType_IDP_TYPE_UNSPECIFIED, idpTypeToPb(domain.IDPType(199)))
}

// The v2 API has no configuration of the fork providers, only their type and options.
func Test_idpToPb_extProvidersReturnNoSettings(t *testing.T) {
	secret := &crypto.CryptoValue{Algorithm: "SECRETalgorithm", KeyID: "SECRETkeyid", Crypted: []byte("SECRETvalue")}
	for _, template := range []*query.IDPTemplate{
		{Type: domain.IDPTypeYandex, YandexIDPTemplate: &query.YandexIDPTemplate{ClientID: "client", ClientSecret: secret}},
		{Type: domain.IDPTypeVKID, VKIDIDPTemplate: &query.VKIDIDPTemplate{ClientID: "client", ServiceToken: secret}},
	} {
		got := idpToPb(template)
		assert.Nil(t, got.GetConfig().GetConfig())
		assert.NotNil(t, got.GetConfig().GetOptions())
		encoded, err := protojson.Marshal(got)
		require.NoError(t, err)
		assert.NotContains(t, string(encoded), "SECRET")
		assert.NotContains(t, string(encoded), "U0VDUkVU")
	}
}
