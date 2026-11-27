// Contract tests of the fork identity provider APIs.
package extidp_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/zitadel/zitadel/internal/api/authz"
	admin_api "github.com/zitadel/zitadel/internal/api/grpc/admin"
	mgmt_api "github.com/zitadel/zitadel/internal/api/grpc/management"
	"github.com/zitadel/zitadel/internal/domain"
	admin_pb "github.com/zitadel/zitadel/pkg/grpc/admin"
	extidp_pb "github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1/extidpconfig"
	idp_pb "github.com/zitadel/zitadel/pkg/grpc/idp"
	idp_v2_pb "github.com/zitadel/zitadel/pkg/grpc/idp/v2"
	mgmt_pb "github.com/zitadel/zitadel/pkg/grpc/management"
	settings_pb "github.com/zitadel/zitadel/pkg/grpc/settings/v2"
)

func TestEnumValuesMatchDomain(t *testing.T) {
	assert.Equal(t, int32(domain.IDPTypeYandex), int32(idp_pb.ProviderType_PROVIDER_TYPE_YANDEX))
	assert.Equal(t, int32(domain.IDPTypeVKID), int32(idp_pb.ProviderType_PROVIDER_TYPE_VKID))
	assert.Equal(t, int32(domain.IDPTypeYandex), int32(idp_v2_pb.IDPType_IDP_TYPE_YANDEX))
	assert.Equal(t, int32(domain.IDPTypeVKID), int32(idp_v2_pb.IDPType_IDP_TYPE_VKID))
	assert.Equal(t, int32(domain.IDPTypeYandex), int32(settings_pb.IdentityProviderType_IDENTITY_PROVIDER_TYPE_YANDEX))
	assert.Equal(t, int32(domain.IDPTypeVKID), int32(settings_pb.IdentityProviderType_IDENTITY_PROVIDER_TYPE_VKID))
}

func TestProviderConfigOneof(t *testing.T) {
	fields := (&idp_pb.ProviderConfig{}).ProtoReflect().Descriptor().Fields()
	for name, want := range map[protoreflect.Name]struct {
		number  protoreflect.FieldNumber
		message protoreflect.FullName
	}{
		"yandex": {number: 1000, message: "zitadel.extidp.v1.YandexConfig"},
		"vkid":   {number: 1001, message: "zitadel.extidp.v1.VKIDConfig"},
	} {
		field := fields.ByName(name)
		require.NotNilf(t, field, "field %s", name)
		assert.Equal(t, want.number, field.Number())
		assert.Equal(t, want.message, field.Message().FullName())
		require.NotNil(t, field.ContainingOneof())
		assert.Equal(t, protoreflect.Name("config"), field.ContainingOneof().Name())
	}

	config := &idp_pb.ProviderConfig{Config: &idp_pb.ProviderConfig_Yandex{Yandex: &extidpconfig.YandexConfig{ClientId: "client"}}}
	assert.Equal(t, "client", config.GetYandex().GetClientId())
	config.Config = &idp_pb.ProviderConfig_Vkid{Vkid: &extidpconfig.VKIDConfig{HasServiceToken: true}}
	assert.True(t, config.GetVkid().GetHasServiceToken())
}

type rpc struct {
	name     protoreflect.Name
	request  protoreflect.FullName
	response protoreflect.FullName
	method   string
	path     string
}

var extRPCs = []rpc{
	{name: "AddYandexProvider", request: "zitadel.extidp.v1.AddYandexProviderRequest", response: "zitadel.extidp.v1.AddYandexProviderResponse", method: "post", path: "/idps/yandex"},
	{name: "UpdateYandexProvider", request: "zitadel.extidp.v1.UpdateYandexProviderRequest", response: "zitadel.extidp.v1.UpdateYandexProviderResponse", method: "put", path: "/idps/yandex/{id}"},
	{name: "AddVKIDProvider", request: "zitadel.extidp.v1.AddVKIDProviderRequest", response: "zitadel.extidp.v1.AddVKIDProviderResponse", method: "post", path: "/idps/vkid"},
	{name: "UpdateVKIDProvider", request: "zitadel.extidp.v1.UpdateVKIDProviderRequest", response: "zitadel.extidp.v1.UpdateVKIDProviderResponse", method: "put", path: "/idps/vkid/{id}"},
	{name: "MigrateGenericOAuthProvider", request: "zitadel.extidp.v1.MigrateGenericOAuthProviderRequest", response: "zitadel.extidp.v1.MigrateGenericOAuthProviderResponse", method: "post", path: "/idps/generic_oauth/{id}/_migrate_yandex"},
}

func TestRPCs(t *testing.T) {
	services := []struct {
		name        string
		descriptor  protoreflect.ServiceDescriptor
		authMethods authz.MethodMapping
		permission  string
	}{
		{
			name:        "admin",
			descriptor:  admin_pb.File_zitadel_admin_proto.Services().ByName("AdminService"),
			authMethods: admin_pb.AdminService_AuthMethods,
			permission:  "iam.idp.write",
		},
		{
			name:        "management",
			descriptor:  mgmt_pb.File_zitadel_management_proto.Services().ByName("ManagementService"),
			authMethods: mgmt_pb.ManagementService_AuthMethods,
			permission:  "org.idp.write",
		},
	}
	for _, service := range services {
		for _, want := range extRPCs {
			t.Run(service.name+"/"+string(want.name), func(t *testing.T) {
				method := service.descriptor.Methods().ByName(want.name)
				require.NotNil(t, method)
				assert.Equal(t, want.request, method.Input().FullName())
				assert.Equal(t, want.response, method.Output().FullName())

				rule, ok := proto.GetExtension(method.Options(), annotations.E_Http).(*annotations.HttpRule)
				require.True(t, ok)
				path := rule.GetPost()
				if want.method == "put" {
					path = rule.GetPut()
				}
				assert.Equal(t, want.path, path)
				assert.Equal(t, "*", rule.GetBody())

				fullName := "/" + string(service.descriptor.FullName()) + "/" + string(want.name)
				assert.Equal(t, authz.Option{Permission: service.permission}, service.authMethods[fullName])
			})
		}
	}
}

// The servers embed the generated Unimplemented types, so new RPCs compile before they are implemented
// and answer with the code Unimplemented.
func TestServersEmbedUnimplemented(t *testing.T) {
	for server, embedded := range map[reflect.Type]string{
		reflect.TypeOf(admin_api.Server{}): "UnimplementedAdminServiceServer",
		reflect.TypeOf(mgmt_api.Server{}):  "UnimplementedManagementServiceServer",
	} {
		field, ok := server.FieldByName(embedded)
		require.Truef(t, ok, "%s does not embed %s", server, embedded)
		assert.True(t, field.Anonymous)
	}

	ctx := context.Background()
	admin := admin_pb.UnimplementedAdminServiceServer{}
	mgmt := mgmt_pb.UnimplementedManagementServiceServer{}
	calls := map[string]func() error{
		"admin AddYandex":    func() error { _, err := admin.AddYandexProvider(ctx, nil); return err },
		"admin UpdateYandex": func() error { _, err := admin.UpdateYandexProvider(ctx, nil); return err },
		"admin AddVKID":      func() error { _, err := admin.AddVKIDProvider(ctx, nil); return err },
		"admin UpdateVKID":   func() error { _, err := admin.UpdateVKIDProvider(ctx, nil); return err },
		"admin Migrate":      func() error { _, err := admin.MigrateGenericOAuthProvider(ctx, nil); return err },
		"mgmt AddYandex":     func() error { _, err := mgmt.AddYandexProvider(ctx, nil); return err },
		"mgmt UpdateYandex":  func() error { _, err := mgmt.UpdateYandexProvider(ctx, nil); return err },
		"mgmt AddVKID":       func() error { _, err := mgmt.AddVKIDProvider(ctx, nil); return err },
		"mgmt UpdateVKID":    func() error { _, err := mgmt.UpdateVKIDProvider(ctx, nil); return err },
		"mgmt Migrate":       func() error { _, err := mgmt.MigrateGenericOAuthProvider(ctx, nil); return err },
	}
	for name, call := range calls {
		assert.Equalf(t, codes.Unimplemented, status.Code(call()), "%s", name)
	}
}

func TestRequestValidation(t *testing.T) {
	validator := func(request any) error {
		v, ok := request.(interface{ Validate() error })
		require.True(t, ok)
		return v.Validate()
	}
	migrate := func(id string, yandex *extidp_pb.AddYandexProviderRequest) *extidp_pb.MigrateGenericOAuthProviderRequest {
		request := &extidp_pb.MigrateGenericOAuthProviderRequest{Id: id}
		if yandex != nil {
			request.Template = &extidp_pb.MigrateGenericOAuthProviderRequest_Yandex{Yandex: yandex}
		}
		return request
	}
	tests := []struct {
		name    string
		request any
		wantErr bool
	}{
		{name: "add yandex", request: &extidp_pb.AddYandexProviderRequest{ClientId: "id", ClientSecret: "secret"}},
		{name: "add yandex without client id", request: &extidp_pb.AddYandexProviderRequest{ClientSecret: "secret"}, wantErr: true},
		{name: "add yandex without client secret", request: &extidp_pb.AddYandexProviderRequest{ClientId: "id"}, wantErr: true},
		{name: "update yandex keeps secret", request: &extidp_pb.UpdateYandexProviderRequest{Id: "1"}},
		{name: "update yandex without id", request: &extidp_pb.UpdateYandexProviderRequest{}, wantErr: true},
		{name: "add vkid public app", request: &extidp_pb.AddVKIDProviderRequest{ClientId: "id"}},
		{name: "add vkid without client id", request: &extidp_pb.AddVKIDProviderRequest{ServiceToken: "token"}, wantErr: true},
		{name: "migrate with empty yandex values", request: migrate("1", &extidp_pb.AddYandexProviderRequest{})},
		{name: "migrate with client secret only", request: migrate("1", &extidp_pb.AddYandexProviderRequest{ClientSecret: "secret"})},
		{name: "migrate without template", request: migrate("1", nil)},
		{name: "migrate without id", request: migrate("", &extidp_pb.AddYandexProviderRequest{}), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validator(tt.request)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestUpdateVKIDServiceTokenPresence(t *testing.T) {
	// not set leaves the token unchanged, an empty string removes it
	assert.Nil(t, (&extidp_pb.UpdateVKIDProviderRequest{}).ServiceToken)
	remove := &extidp_pb.UpdateVKIDProviderRequest{ServiceToken: proto.String("")}
	data, err := proto.Marshal(remove)
	require.NoError(t, err)
	got := new(extidp_pb.UpdateVKIDProviderRequest)
	require.NoError(t, proto.Unmarshal(data, got))
	require.NotNil(t, got.ServiceToken)
	assert.Empty(t, got.GetServiceToken())
}
