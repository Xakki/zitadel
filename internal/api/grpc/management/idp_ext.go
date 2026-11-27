package management

import (
	"context"

	"github.com/zitadel/zitadel/internal/api/authz"
	idp_grpc "github.com/zitadel/zitadel/internal/api/grpc/idp"
	object_pb "github.com/zitadel/zitadel/internal/api/grpc/object"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
)

// RPCs of the fork identity providers on organization level. Like the RPCs of the Google provider,
// they are protected by the permission "org.idp.write" of their auth option
// and act on the organization of the request context.
//
// MigrateGenericOAuthProvider is not implemented yet and answered by the embedded unimplemented server.

func (s *Server) AddYandexProvider(ctx context.Context, req *extidp.AddYandexProviderRequest) (*extidp.AddYandexProviderResponse, error) {
	id, details, err := s.command.AddOrgYandexProvider(ctx, authz.GetCtxData(ctx).OrgID, idp_grpc.AddYandexProviderToCommand(req))
	if err != nil {
		return nil, err
	}
	return &extidp.AddYandexProviderResponse{
		Id:      id,
		Details: object_pb.DomainToAddDetailsPb(details),
	}, nil
}

func (s *Server) UpdateYandexProvider(ctx context.Context, req *extidp.UpdateYandexProviderRequest) (*extidp.UpdateYandexProviderResponse, error) {
	details, err := s.command.UpdateOrgYandexProvider(ctx, authz.GetCtxData(ctx).OrgID, req.GetId(), idp_grpc.UpdateYandexProviderToCommand(req))
	if err != nil {
		return nil, err
	}
	return &extidp.UpdateYandexProviderResponse{
		Details: object_pb.DomainToChangeDetailsPb(details),
	}, nil
}

func (s *Server) AddVKIDProvider(ctx context.Context, req *extidp.AddVKIDProviderRequest) (*extidp.AddVKIDProviderResponse, error) {
	id, details, err := s.command.AddOrgVKIDProvider(ctx, authz.GetCtxData(ctx).OrgID, idp_grpc.AddVKIDProviderToCommand(req))
	if err != nil {
		return nil, err
	}
	return &extidp.AddVKIDProviderResponse{
		Id:      id,
		Details: object_pb.DomainToAddDetailsPb(details),
	}, nil
}

func (s *Server) UpdateVKIDProvider(ctx context.Context, req *extidp.UpdateVKIDProviderRequest) (*extidp.UpdateVKIDProviderResponse, error) {
	details, err := s.command.UpdateOrgVKIDProvider(ctx, authz.GetCtxData(ctx).OrgID, req.GetId(), idp_grpc.UpdateVKIDProviderToCommand(req))
	if err != nil {
		return nil, err
	}
	return &extidp.UpdateVKIDProviderResponse{
		Details: object_pb.DomainToChangeDetailsPb(details),
	}, nil
}
