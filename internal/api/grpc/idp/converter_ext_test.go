package idp

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/zitadel/zitadel/internal/command"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1/extidpconfig"
	idp_pb "github.com/zitadel/zitadel/pkg/grpc/idp"
)

func Test_providerTypeToPb(t *testing.T) {
	want := map[domain.IDPType]idp_pb.ProviderType{
		domain.IDPTypeUnspecified:      idp_pb.ProviderType_PROVIDER_TYPE_UNSPECIFIED,
		domain.IDPTypeOIDC:             idp_pb.ProviderType_PROVIDER_TYPE_OIDC,
		domain.IDPTypeJWT:              idp_pb.ProviderType_PROVIDER_TYPE_JWT,
		domain.IDPTypeOAuth:            idp_pb.ProviderType_PROVIDER_TYPE_OAUTH,
		domain.IDPTypeLDAP:             idp_pb.ProviderType_PROVIDER_TYPE_LDAP,
		domain.IDPTypeAzureAD:          idp_pb.ProviderType_PROVIDER_TYPE_AZURE_AD,
		domain.IDPTypeGitHub:           idp_pb.ProviderType_PROVIDER_TYPE_GITHUB,
		domain.IDPTypeGitHubEnterprise: idp_pb.ProviderType_PROVIDER_TYPE_GITHUB_ES,
		domain.IDPTypeGitLab:           idp_pb.ProviderType_PROVIDER_TYPE_GITLAB,
		domain.IDPTypeGitLabSelfHosted: idp_pb.ProviderType_PROVIDER_TYPE_GITLAB_SELF_HOSTED,
		domain.IDPTypeGoogle:           idp_pb.ProviderType_PROVIDER_TYPE_GOOGLE,
		domain.IDPTypeApple:            idp_pb.ProviderType_PROVIDER_TYPE_APPLE,
		domain.IDPTypeSAML:             idp_pb.ProviderType_PROVIDER_TYPE_SAML,
		domain.IDPTypeZitadel:          idp_pb.ProviderType_PROVIDER_TYPE_ZITADEL,
		domain.IDPTypeYandex:           idp_pb.ProviderType_PROVIDER_TYPE_YANDEX,
		domain.IDPTypeVKID:             idp_pb.ProviderType_PROVIDER_TYPE_VKID,
		domain.IDPType(199):            idp_pb.ProviderType_PROVIDER_TYPE_UNSPECIFIED,
	}
	for idpType, expected := range want {
		assert.Equal(t, expected, providerTypeToPb(idpType), "type %d", idpType)
	}
	assert.EqualValues(t, 200, providerTypeToPb(domain.IDPTypeYandex))
	assert.EqualValues(t, 201, providerTypeToPb(domain.IDPTypeVKID))
}

func Test_ProviderToPb_extProviders(t *testing.T) {
	const marker = "SECRETencryptedvalue"
	secret := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "SECRETalgorithm", KeyID: "SECRETkeyid", Crypted: []byte(marker)}

	tests := []struct {
		name     string
		template *query.IDPTemplate
		want     *idp_pb.ProviderConfig
	}{
		{
			name: "yandex",
			template: &query.IDPTemplate{
				Type: domain.IDPTypeYandex,
				YandexIDPTemplate: &query.YandexIDPTemplate{
					ClientID: "client", ClientSecret: secret, Scopes: []string{"login:email"}, LegacyIDAttribute: "psuid",
				},
			},
			want: &idp_pb.ProviderConfig{
				Options: &idp_pb.Options{},
				Config:  &idp_pb.ProviderConfig_Yandex{Yandex: &extidpconfig.YandexConfig{ClientId: "client", Scopes: []string{"login:email"}}},
			},
		},
		{
			name: "vk, confidential application",
			template: &query.IDPTemplate{
				Type:                domain.IDPTypeVKID,
				AssumeEmailVerified: true,
				VKIDIDPTemplate:     &query.VKIDIDPTemplate{ClientID: "client", ServiceToken: secret, Scopes: []string{"email"}},
			},
			want: &idp_pb.ProviderConfig{
				Options: &idp_pb.Options{AssumeEmailVerified: true},
				Config:  &idp_pb.ProviderConfig_Vkid{Vkid: &extidpconfig.VKIDConfig{ClientId: "client", Scopes: []string{"email"}, HasServiceToken: true}},
			},
		},
		{
			name: "vk, public application",
			template: &query.IDPTemplate{
				Type:            domain.IDPTypeVKID,
				VKIDIDPTemplate: &query.VKIDIDPTemplate{ClientID: "client"},
			},
			want: &idp_pb.ProviderConfig{
				Options: &idp_pb.Options{},
				Config:  &idp_pb.ProviderConfig_Vkid{Vkid: &extidpconfig.VKIDConfig{ClientId: "client"}},
			},
		},
		{
			name:     "ext type without settings",
			template: &query.IDPTemplate{Type: domain.IDPTypeVKID},
			want:     &idp_pb.ProviderConfig{Options: &idp_pb.Options{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ProviderToPb(tt.template)
			assert.True(t, proto.Equal(tt.want, got.GetConfig()), "got %v", got.GetConfig())

			encoded, err := protojson.Marshal(got)
			require.NoError(t, err)
			for _, forbidden := range []string{"SECRET", base64.StdEncoding.EncodeToString([]byte(marker)), "clientSecret", `"serviceToken"`, "psuid"} {
				assert.NotContains(t, string(encoded), forbidden)
			}
		})
	}
}

// The configurations returned by the APIs have no field which could carry a secret.
func Test_extProviderConfigsHaveNoSecretFields(t *testing.T) {
	fields := func(message proto.Message) []string {
		descriptors := message.ProtoReflect().Descriptor().Fields()
		names := make([]string, descriptors.Len())
		for i := range names {
			names[i] = string(descriptors.Get(i).Name())
		}
		return names
	}
	assert.ElementsMatch(t, []string{"client_id", "scopes"}, fields(new(extidpconfig.YandexConfig)))
	assert.ElementsMatch(t, []string{"client_id", "scopes", "has_service_token"}, fields(new(extidpconfig.VKIDConfig)))
	hasToken := new(extidpconfig.VKIDConfig).ProtoReflect().Descriptor().Fields().ByName("has_service_token")
	assert.Equal(t, protoreflect.BoolKind, hasToken.Kind())
}

func Test_extProviderToCommand(t *testing.T) {
	options := &idp_pb.Options{IsCreationAllowed: true, AssumeEmailVerified: true}
	wantOptions := idp.Options{IsCreationAllowed: true, AssumeEmailVerified: true}
	scopes := []string{"a", "b"}

	assert.Equal(t,
		command.YandexProvider{Name: "name", ClientID: "id", ClientSecret: "secret", Scopes: scopes, IDPOptions: wantOptions},
		AddYandexProviderToCommand(&extidp.AddYandexProviderRequest{Name: "name", ClientId: "id", ClientSecret: "secret", Scopes: scopes, ProviderOptions: options}),
	)
	assert.Equal(t,
		command.YandexProvider{Name: "name", ClientID: "id", ClientSecret: "secret", Scopes: scopes, IDPOptions: wantOptions},
		UpdateYandexProviderToCommand(&extidp.UpdateYandexProviderRequest{Id: "1", Name: "name", ClientId: "id", ClientSecret: "secret", Scopes: scopes, ProviderOptions: options}),
	)
	// an update replaces the values: omitted options are false
	assert.Equal(t, command.YandexProvider{ClientID: "id"}, UpdateYandexProviderToCommand(&extidp.UpdateYandexProviderRequest{Id: "1", ClientId: "id"}))
	assert.Equal(t,
		command.VKIDProvider{Name: "name", ClientID: "id", ServiceToken: "token", Scopes: scopes, IDPOptions: wantOptions},
		AddVKIDProviderToCommand(&extidp.AddVKIDProviderRequest{Name: "name", ClientId: "id", ServiceToken: "token", Scopes: scopes, ProviderOptions: options}),
	)
	assert.Equal(t, command.VKIDProvider{ClientID: "id"}, AddVKIDProviderToCommand(&extidp.AddVKIDProviderRequest{ClientId: "id"}))

	for name, tt := range map[string]struct {
		token *string
		want  command.VKIDProvider
	}{
		"not set keeps the token":    {token: nil, want: command.VKIDProvider{ClientID: "id"}},
		"empty removes the token":    {token: proto.String(""), want: command.VKIDProvider{ClientID: "id", RemoveServiceToken: true}},
		"a value replaces the token": {token: proto.String("token"), want: command.VKIDProvider{ClientID: "id", ServiceToken: "token"}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, UpdateVKIDProviderToCommand(&extidp.UpdateVKIDProviderRequest{Id: "1", ClientId: "id", ServiceToken: tt.token}))
		})
	}
}

func TestMigrateYandexProviderToCommand(t *testing.T) {
	// a migration without template keeps every value of the migrated provider
	assert.Equal(t, command.YandexProviderMigration{}, MigrateYandexProviderToCommand(nil))
	assert.Equal(t, command.YandexProviderMigration{}, MigrateYandexProviderToCommand(&extidp.AddYandexProviderRequest{}))

	// set options replace the stored ones, even if all of them are unset
	assert.Equal(t, command.YandexProviderMigration{IDPOptions: &idp.Options{}},
		MigrateYandexProviderToCommand(&extidp.AddYandexProviderRequest{ProviderOptions: &idp_pb.Options{}}))

	assert.Equal(t,
		command.YandexProviderMigration{
			Name:         "name",
			ClientID:     "client",
			ClientSecret: "secret",
			Scopes:       []string{"login:email"},
			IDPOptions: &idp.Options{
				IsAutoCreation:      true,
				AutoLinkingOption:   domain.AutoLinkingOptionEmail,
				AssumeEmailVerified: true,
			},
		},
		MigrateYandexProviderToCommand(&extidp.AddYandexProviderRequest{
			Name:         "name",
			ClientId:     "client",
			ClientSecret: "secret",
			Scopes:       []string{"login:email"},
			ProviderOptions: &idp_pb.Options{
				IsAutoCreation:      true,
				AutoLinking:         idp_pb.AutoLinkingOption_AUTO_LINKING_OPTION_EMAIL,
				AssumeEmailVerified: true,
			},
		}),
	)
}
