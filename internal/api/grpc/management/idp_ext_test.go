package management

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
	mgmt_pb "github.com/zitadel/zitadel/pkg/grpc/management"
)

// The commands do not check permissions, so the RPCs of the fork providers
// must be protected exactly like the ones of the Google provider.
func Test_extProviderRPCPermissions(t *testing.T) {
	methods := new(Server).AuthMethods()
	for method, upstream := range map[string]string{
		mgmt_pb.ManagementService_AddYandexProvider_FullMethodName:           mgmt_pb.ManagementService_AddGoogleProvider_FullMethodName,
		mgmt_pb.ManagementService_UpdateYandexProvider_FullMethodName:        mgmt_pb.ManagementService_UpdateGoogleProvider_FullMethodName,
		mgmt_pb.ManagementService_AddVKIDProvider_FullMethodName:             mgmt_pb.ManagementService_AddGoogleProvider_FullMethodName,
		mgmt_pb.ManagementService_UpdateVKIDProvider_FullMethodName:          mgmt_pb.ManagementService_UpdateGoogleProvider_FullMethodName,
		mgmt_pb.ManagementService_MigrateGenericOAuthProvider_FullMethodName: mgmt_pb.ManagementService_MigrateGenericOIDCProvider_FullMethodName,
	} {
		option, ok := methods[method]
		require.True(t, ok, "%s must require authorization", method)
		assert.Equal(t, methods[upstream], option, method)
		assert.Equal(t, authz.Option{Permission: "org.idp.write"}, option, method)
	}
}

// The migration of a generic OAuth provider is not offered yet.
func TestServer_MigrateGenericOAuthProvider_unimplemented(t *testing.T) {
	resp, err := new(Server).MigrateGenericOAuthProvider(context.Background(), &extidp.MigrateGenericOAuthProviderRequest{Id: "1"})
	assert.Nil(t, resp)
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}
