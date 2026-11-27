package command

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/command/preparation"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Migration of a generic OAuth provider, which is used for Yandex ID, to the Yandex ID provider.
// The provider keeps its ID, therefore the links of the users and of the login policies stay valid.
// There is no way back. Like the other commands of the fork providers, these check no permissions
// themselves: the APIs enforce "iam.idp.write" for instance and "org.idp.write" for organization providers.
//
// The custom icon and the field mapping of the generic provider are not taken over,
// as the Yandex ID provider supports neither of them.

// YandexProviderMigration is the input of the migration. Every field is optional:
// empty values are taken from the migrated generic OAuth provider.
type YandexProviderMigration struct {
	Name     string
	ClientID string
	// ClientSecret replaces the client secret. If it is empty, the stored encrypted secret is copied.
	// It is required if ClientID changes the client ID.
	ClientSecret string
	Scopes       []string
	// IDPOptions replace all options of the provider, nil keeps them.
	IDPOptions *idp.Options
}

// yandexUserIDAttribute is the only user ID attribute which can be migrated. It is the one of the
// Yandex ID provider, so that the external user IDs of the existing links stay valid.
const yandexUserIDAttribute = "id"

// yandexOAuthHosts are the domains of the Yandex OAuth server.
var yandexOAuthHosts = []string{"oauth.yandex.ru", "oauth.yandex.com"}

// usesYandexID reports whether all endpoints of the generic OAuth provider are the ones of Yandex ID.
// The migration sends the client secret of the provider to Yandex, so no other provider may be migrated.
func usesYandexID(source *OAuthIDPWriteModel) bool {
	return isHTTPSEndpoint(source.AuthorizationEndpoint, "/authorize", yandexOAuthHosts...) &&
		isHTTPSEndpoint(source.TokenEndpoint, "/token", yandexOAuthHosts...) &&
		isHTTPSEndpoint(source.UserEndpoint, "/info", "login.yandex.ru")
}

// isHTTPSEndpoint reports whether endpoint is an HTTPS URL on the default port
// with the path and one of the hosts. A query is allowed.
func isHTTPSEndpoint(endpoint, path string, hosts ...string) bool {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.User == nil && (u.Port() == "" || u.Port() == "443") &&
		slices.Contains(hosts, strings.ToLower(u.Hostname())) && u.Path == path
}

// toYandexProvider returns the Yandex ID provider which replaces the generic OAuth provider source.
// The request validation of the APIs is skipped for the migration, so all limits are checked here.
// The client secret of the result is empty if the stored one is kept.
func (m YandexProviderMigration) toYandexProvider(source *OAuthIDPWriteModel) (YandexProvider, error) {
	if source.IDAttribute != yandexUserIDAttribute {
		return YandexProvider{}, zerrors.ThrowPreconditionFailed(nil, "EXTIDP-Mi4aT8", "Errors.Invalid.Argument")
	}
	if !usesYandexID(source) {
		return YandexProvider{}, zerrors.ThrowPreconditionFailed(nil, "EXTIDP-Me7pK3", "Errors.Invalid.Argument")
	}
	clientID := strings.TrimSpace(m.ClientID)
	clientSecret := strings.TrimSpace(m.ClientSecret)
	if clientSecret == "" && clientID != "" && clientID != source.ClientID {
		// the stored secret belongs to the stored client ID
		return YandexProvider{}, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Mc2sW6", "Errors.Invalid.Argument")
	}
	if clientSecret == "" && source.ClientSecret == nil {
		return YandexProvider{}, zerrors.ThrowPreconditionFailed(nil, "EXTIDP-Ms9kQ1", "Errors.Invalid.Argument")
	}
	provider := YandexProvider{
		Name:         cmp.Or(strings.TrimSpace(m.Name), source.Name),
		ClientID:     cmp.Or(clientID, source.ClientID),
		ClientSecret: clientSecret,
		Scopes:       m.Scopes,
		IDPOptions:   source.Options,
	}
	if len(provider.Scopes) == 0 {
		provider.Scopes = source.Scopes
	}
	if m.IDPOptions != nil {
		provider.IDPOptions = *m.IDPOptions
	}
	return normalizeYandexProvider(provider)
}

// migratedYandexSecret returns the new client secret encrypted, or the stored one if there is no new one.
func (c *Commands) migratedYandexSecret(provider YandexProvider, source *OAuthIDPWriteModel) (*crypto.CryptoValue, error) {
	if provider.ClientSecret == "" {
		return source.ClientSecret, nil
	}
	return crypto.Encrypt([]byte(provider.ClientSecret), c.idpConfigEncryption)
}

// MigrateInstanceGenericOAuthToYandexProvider migrates a generic OAuth provider of the instance.
func (c *Commands) MigrateInstanceGenericOAuthToYandexProvider(ctx context.Context, id string, migration YandexProviderMigration) (*domain.ObjectDetails, error) {
	instanceID := authz.GetInstance(ctx).InstanceID()
	instanceAgg := instance.NewAggregate(instanceID)
	writeModel := NewOAuthInstanceIDPWriteModel(instanceID, id)
	cmds, err := preparation.PrepareCommands(ctx, c.eventstore.Filter, c.prepareMigrateInstanceGenericOAuthToYandexProvider(instanceAgg, writeModel, migration))
	if err != nil {
		return nil, err
	}
	pushedEvents, err := c.eventstore.Push(ctx, cmds...)
	if err != nil {
		return nil, err
	}
	return pushedEventsToObjectDetails(pushedEvents), nil
}

// MigrateOrgGenericOAuthToYandexProvider migrates a generic OAuth provider of the organization resourceOwner.
func (c *Commands) MigrateOrgGenericOAuthToYandexProvider(ctx context.Context, resourceOwner, id string, migration YandexProviderMigration) (*domain.ObjectDetails, error) {
	orgAgg := org.NewAggregate(resourceOwner)
	writeModel := NewOAuthOrgIDPWriteModel(resourceOwner, id)
	cmds, err := preparation.PrepareCommands(ctx, c.eventstore.Filter, c.prepareMigrateOrgGenericOAuthToYandexProvider(orgAgg, writeModel, migration))
	if err != nil {
		return nil, err
	}
	pushedEvents, err := c.eventstore.Push(ctx, cmds...)
	if err != nil {
		return nil, err
	}
	return pushedEventsToObjectDetails(pushedEvents), nil
}

func (c *Commands) prepareMigrateInstanceGenericOAuthToYandexProvider(a *instance.Aggregate, writeModel *InstanceOAuthIDPWriteModel, migration YandexProviderMigration) preparation.Validation {
	return func() (_ preparation.CreateCommands, err error) {
		if writeModel.ID, err = normalizeExtIDPID(writeModel.ID); err != nil {
			return nil, err
		}
		return func(ctx context.Context, filter preparation.FilterToQueryReducer) ([]eventstore.Command, error) {
			events, err := filter(ctx, writeModel.Query())
			if err != nil {
				return nil, err
			}
			writeModel.AppendEvents(events...)
			if err = writeModel.Reduce(); err != nil {
				return nil, err
			}
			// an already migrated provider does not exist as generic OAuth provider anymore
			if !writeModel.State.Exists() {
				return nil, zerrors.ThrowNotFound(nil, "EXTIDP-Mi6nF2", "Errors.IDPConfig.NotExisting")
			}
			provider, err := migration.toYandexProvider(&writeModel.OAuthIDPWriteModel)
			if err != nil {
				return nil, err
			}
			secret, err := c.migratedYandexSecret(provider, &writeModel.OAuthIDPWriteModel)
			if err != nil {
				return nil, err
			}
			return []eventstore.Command{
				instance.NewOAuthIDPMigratedYandexEvent(
					ctx,
					&a.Aggregate,
					writeModel.ID,
					provider.Name,
					provider.ClientID,
					secret,
					provider.Scopes,
					provider.IDPOptions,
				),
			}, nil
		}, nil
	}
}

func (c *Commands) prepareMigrateOrgGenericOAuthToYandexProvider(a *org.Aggregate, writeModel *OrgOAuthIDPWriteModel, migration YandexProviderMigration) preparation.Validation {
	return func() (_ preparation.CreateCommands, err error) {
		if writeModel.ID, err = normalizeExtIDPID(writeModel.ID); err != nil {
			return nil, err
		}
		return func(ctx context.Context, filter preparation.FilterToQueryReducer) ([]eventstore.Command, error) {
			events, err := filter(ctx, writeModel.Query())
			if err != nil {
				return nil, err
			}
			writeModel.AppendEvents(events...)
			if err = writeModel.Reduce(); err != nil {
				return nil, err
			}
			// an already migrated provider does not exist as generic OAuth provider anymore
			if !writeModel.State.Exists() {
				return nil, zerrors.ThrowNotFound(nil, "EXTIDP-Mo3dR8", "Errors.Org.IDPConfig.NotExisting")
			}
			provider, err := migration.toYandexProvider(&writeModel.OAuthIDPWriteModel)
			if err != nil {
				return nil, err
			}
			secret, err := c.migratedYandexSecret(provider, &writeModel.OAuthIDPWriteModel)
			if err != nil {
				return nil, err
			}
			return []eventstore.Command{
				org.NewOAuthIDPMigratedYandexEvent(
					ctx,
					&a.Aggregate,
					writeModel.ID,
					provider.Name,
					provider.ClientID,
					secret,
					provider.Scopes,
					provider.IDPOptions,
				),
			}, nil
		}, nil
	}
}
