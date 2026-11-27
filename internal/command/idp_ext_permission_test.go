package command_test

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/zerrors"
	"github.com/zitadel/zitadel/pkg/grpc/admin"
	"github.com/zitadel/zitadel/pkg/grpc/management"
)

// The IdP commands have no permission check of their own, neither the upstream ones like Google nor the fork ones.
// The API interceptor enforces the permission of the RPC options with [authz.CheckUserAuthorization].
// This test runs that check with the generated options and the default role permissions.

// extRoleVerifier authenticates a user who is a member with a single role.
type extRoleVerifier struct {
	authz.APITokenVerifier
	role string
}

func (v extRoleVerifier) VerifyAccessToken(context.Context, string) (userID, clientID, agentID, prefLang, resourceOwner string, err error) {
	return "user1", "", "", "", "org1", nil
}

func (v extRoleVerifier) ExistsOrg(_ context.Context, id, _ string) (string, error) {
	return id, nil
}

func (v extRoleVerifier) CheckOrgActive(context.Context, string) error {
	return nil
}

func (v extRoleVerifier) SearchMyMemberships(context.Context, string, bool) ([]*authz.Membership, error) {
	return []*authz.Membership{{MemberType: authz.MemberTypeOrganization, AggregateID: "org1", ObjectID: "org1", Roles: []string{v.role}}}, nil
}

func extDefaultRoleMappings(t *testing.T) []authz.RoleMapping {
	t.Helper()
	content, err := os.ReadFile("../../cmd/defaults.yaml")
	require.NoError(t, err)
	var config struct {
		InternalAuthZ authz.Config
	}
	require.NoError(t, yaml.Unmarshal(content, &config))
	require.NotEmpty(t, config.InternalAuthZ.RolePermissionMappings)
	return config.InternalAuthZ.RolePermissionMappings
}

func TestYandexVKIDPermissions(t *testing.T) {
	roleMappings := extDefaultRoleMappings(t)

	levels := []struct {
		name       string
		methods    authz.MethodMapping
		permission string
		allowed    []string
		denied     []string
		rpcs       map[string]string // fork RPC to the RPC of the Google provider it must match
	}{
		{
			name:       "instance",
			methods:    admin.AdminService_AuthMethods,
			permission: "iam.idp.write",
			allowed:    []string{"IAM_OWNER"},
			denied:     []string{"IAM_OWNER_VIEWER", "IAM_ORG_MANAGER", "IAM_USER_MANAGER", "ORG_OWNER", "ORG_SETTINGS_MANAGER"},
			rpcs: map[string]string{
				admin.AdminService_AddYandexProvider_FullMethodName:           admin.AdminService_AddGoogleProvider_FullMethodName,
				admin.AdminService_UpdateYandexProvider_FullMethodName:        admin.AdminService_UpdateGoogleProvider_FullMethodName,
				admin.AdminService_AddVKIDProvider_FullMethodName:             admin.AdminService_AddGoogleProvider_FullMethodName,
				admin.AdminService_UpdateVKIDProvider_FullMethodName:          admin.AdminService_UpdateGoogleProvider_FullMethodName,
				admin.AdminService_MigrateGenericOAuthProvider_FullMethodName: admin.AdminService_MigrateGenericOIDCProvider_FullMethodName,
			},
		},
		{
			name:       "org",
			methods:    management.ManagementService_AuthMethods,
			permission: "org.idp.write",
			allowed:    []string{"ORG_OWNER", "IAM_OWNER"},
			denied:     []string{"ORG_OWNER_VIEWER", "ORG_USER_MANAGER", "ORG_PROJECT_CREATOR", "IAM_OWNER_VIEWER"},
			rpcs: map[string]string{
				management.ManagementService_AddYandexProvider_FullMethodName:           management.ManagementService_AddGoogleProvider_FullMethodName,
				management.ManagementService_UpdateYandexProvider_FullMethodName:        management.ManagementService_UpdateGoogleProvider_FullMethodName,
				management.ManagementService_AddVKIDProvider_FullMethodName:             management.ManagementService_AddGoogleProvider_FullMethodName,
				management.ManagementService_UpdateVKIDProvider_FullMethodName:          management.ManagementService_UpdateGoogleProvider_FullMethodName,
				management.ManagementService_MigrateGenericOAuthProvider_FullMethodName: management.ManagementService_MigrateGenericOIDCProvider_FullMethodName,
			},
		},
	}
	for _, level := range levels {
		t.Run(level.name, func(t *testing.T) {
			for method, googleMethod := range level.rpcs {
				t.Run(method, func(t *testing.T) {
					option, ok := level.methods[method]
					require.True(t, ok, "the RPC has no auth option")
					assert.Equal(t, level.methods[googleMethod], option, "the permission must match the one of Google")
					assert.Equal(t, level.permission, option.Permission)

					check := func(role string) error {
						_, err := authz.CheckUserAuthorization(context.Background(), &struct{}{}, authz.BearerPrefix+"token",
							"org1", "", extRoleVerifier{role: role}, nil, roleMappings, option, method)
						return err
					}
					for _, role := range level.allowed {
						assert.NoError(t, check(role), role)
					}
					for _, role := range level.denied {
						err := check(role)
						assert.True(t, zerrors.IsPermissionDenied(err), "%s must be denied, got: %v", role, err)
					}
				})
			}
		})
	}
}
