package idp

import (
	"github.com/zitadel/zitadel/internal/command"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1/extidpconfig"
	idp_pb "github.com/zitadel/zitadel/pkg/grpc/idp"
)

// Converters of the fork identity providers, shared by the admin and management APIs.

// extConfigToPb sets the configuration of a fork identity provider.
// Secrets are never returned, VK ID only reports whether a service token is configured.
func extConfigToPb(providerConfig *idp_pb.ProviderConfig, template *query.IDPTemplate) {
	switch {
	case template.YandexIDPTemplate != nil:
		providerConfig.Config = &idp_pb.ProviderConfig_Yandex{
			Yandex: &extidpconfig.YandexConfig{
				ClientId: template.YandexIDPTemplate.ClientID,
				Scopes:   template.YandexIDPTemplate.Scopes,
			},
		}
	case template.VKIDIDPTemplate != nil:
		providerConfig.Config = &idp_pb.ProviderConfig_Vkid{
			Vkid: &extidpconfig.VKIDConfig{
				ClientId:        template.VKIDIDPTemplate.ClientID,
				Scopes:          template.VKIDIDPTemplate.Scopes,
				HasServiceToken: template.VKIDIDPTemplate.ServiceToken != nil,
			},
		}
	}
}

func AddYandexProviderToCommand(req *extidp.AddYandexProviderRequest) command.YandexProvider {
	return command.YandexProvider{
		Name:         req.GetName(),
		ClientID:     req.GetClientId(),
		ClientSecret: req.GetClientSecret(),
		Scopes:       req.GetScopes(),
		IDPOptions:   OptionsToCommand(req.GetProviderOptions()),
	}
}

// UpdateYandexProviderToCommand converts the request. An empty client secret keeps the stored one.
func UpdateYandexProviderToCommand(req *extidp.UpdateYandexProviderRequest) command.YandexProvider {
	return command.YandexProvider{
		Name:         req.GetName(),
		ClientID:     req.GetClientId(),
		ClientSecret: req.GetClientSecret(),
		Scopes:       req.GetScopes(),
		IDPOptions:   OptionsToCommand(req.GetProviderOptions()),
	}
}

// MigrateYandexProviderToCommand converts the template of a migration, which may be nil.
// Unset values are kept from the migrated provider. Provider options, if set, replace all of its options.
func MigrateYandexProviderToCommand(req *extidp.AddYandexProviderRequest) command.YandexProviderMigration {
	migration := command.YandexProviderMigration{
		Name:         req.GetName(),
		ClientID:     req.GetClientId(),
		ClientSecret: req.GetClientSecret(),
		Scopes:       req.GetScopes(),
	}
	if options := req.GetProviderOptions(); options != nil {
		converted := OptionsToCommand(options)
		migration.IDPOptions = &converted
	}
	return migration
}

func AddVKIDProviderToCommand(req *extidp.AddVKIDProviderRequest) command.VKIDProvider {
	return command.VKIDProvider{
		Name:         req.GetName(),
		ClientID:     req.GetClientId(),
		ServiceToken: req.GetServiceToken(),
		Scopes:       req.GetScopes(),
		IDPOptions:   OptionsToCommand(req.GetProviderOptions()),
	}
}

// UpdateVKIDProviderToCommand converts the request.
// A service token which is not set keeps the stored one, an empty one removes it.
func UpdateVKIDProviderToCommand(req *extidp.UpdateVKIDProviderRequest) command.VKIDProvider {
	return command.VKIDProvider{
		Name:               req.GetName(),
		ClientID:           req.GetClientId(),
		ServiceToken:       req.GetServiceToken(),
		RemoveServiceToken: req.ServiceToken != nil && req.GetServiceToken() == "",
		Scopes:             req.GetScopes(),
		IDPOptions:         OptionsToCommand(req.GetProviderOptions()),
	}
}
