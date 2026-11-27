package admin

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zitadel/zitadel/internal/api/authz"
	admin_pb "github.com/zitadel/zitadel/pkg/grpc/admin"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
)

// The commands do not check permissions, so the RPCs of the fork providers
// must be protected exactly like the ones of the Google provider.
func Test_extProviderRPCPermissions(t *testing.T) {
	methods := new(Server).AuthMethods()
	for method, upstream := range map[string]string{
		admin_pb.AdminService_AddYandexProvider_FullMethodName:           admin_pb.AdminService_AddGoogleProvider_FullMethodName,
		admin_pb.AdminService_UpdateYandexProvider_FullMethodName:        admin_pb.AdminService_UpdateGoogleProvider_FullMethodName,
		admin_pb.AdminService_AddVKIDProvider_FullMethodName:             admin_pb.AdminService_AddGoogleProvider_FullMethodName,
		admin_pb.AdminService_UpdateVKIDProvider_FullMethodName:          admin_pb.AdminService_UpdateGoogleProvider_FullMethodName,
		admin_pb.AdminService_MigrateGenericOAuthProvider_FullMethodName: admin_pb.AdminService_MigrateGenericOIDCProvider_FullMethodName,
	} {
		option, ok := methods[method]
		require.True(t, ok, "%s must require authorization", method)
		assert.Equal(t, methods[upstream], option, method)
		assert.Equal(t, authz.Option{Permission: "iam.idp.write"}, option, method)
	}
}

// The migration of a generic OAuth provider is not offered yet.
func TestServer_MigrateGenericOAuthProvider_unimplemented(t *testing.T) {
	resp, err := new(Server).MigrateGenericOAuthProvider(context.Background(), &extidp.MigrateGenericOAuthProviderRequest{Id: "1"})
	assert.Nil(t, resp)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}
