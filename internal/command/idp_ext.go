package command

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Inputs and validation of the commands of the fork identity providers.
// Like the commands of the upstream providers they do not check permissions themselves:
// the APIs enforce "iam.idp.write" for instance and "org.idp.write" for organization providers.

// YandexProvider is the input of the add and update commands of a Yandex ID provider.
type YandexProvider struct {
	// Name shown to users, "Yandex" if empty.
	Name     string
	ClientID string
	// ClientSecret is required to add a provider. On update an empty value keeps the current secret.
	ClientSecret string
	// Scopes requested from Yandex ID, [yandex.DefaultScopes] if empty.
	Scopes     []string
	IDPOptions idp.Options
}

// VKIDProvider is the input of the add and update commands of a VK ID provider.
type VKIDProvider struct {
	// Name shown to users, "VK ID" if empty.
	Name     string
	ClientID string
	// ServiceToken of a confidential VK ID application, empty for a public one.
	// On update an empty value keeps the current token.
	ServiceToken string
	// RemoveServiceToken removes the stored service token on update, as an empty ServiceToken keeps it.
	// It must not be combined with a ServiceToken.
	RemoveServiceToken bool
	// Scopes requested from VK ID, ["email"] if empty.
	Scopes     []string
	IDPOptions idp.Options
}

// vkidDefaultScopes are stored if no scopes are configured, as VK ID does not return the email without them.
var vkidDefaultScopes = []string{"email"}

// Value limits of the fork identity providers, counted in characters like the rules of
// zitadel/extidp/v1/extidp.proto. The commands enforce all of them, because the proto rules
// do not cover updates and are skipped for the migration of a generic OAuth provider.
const (
	extIDPMaxIDLength           = 200
	extIDPMaxNameLength         = 200
	extIDPMaxClientIDLength     = 200
	yandexMaxClientSecretLength = 200
	vkidMaxServiceTokenLength   = 500
	extIDPMaxScopes             = 20
	extIDPMaxScopeLength        = 100
)

func normalizeExtIDPID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" || utf8.RuneCountInString(id) > extIDPMaxIDLength {
		return "", zerrors.ThrowInvalidArgument(nil, "EXTIDP-Ci4dK7", "Errors.Invalid.Argument")
	}
	return id, nil
}

// normalizeYandexProvider trims the values, applies the defaults and checks the limits.
// An empty client secret is valid here, the add commands additionally require it.
func normalizeYandexProvider(provider YandexProvider) (_ YandexProvider, err error) {
	if provider.Name, err = normalizeExtIDPName(provider.Name, domain.IDPTypeYandex); err != nil {
		return YandexProvider{}, err
	}
	if provider.ClientID, err = normalizeExtIDPClientID(provider.ClientID); err != nil {
		return YandexProvider{}, err
	}
	provider.ClientSecret = strings.TrimSpace(provider.ClientSecret)
	if utf8.RuneCountInString(provider.ClientSecret) > yandexMaxClientSecretLength {
		return YandexProvider{}, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cs9wB2", "Errors.Invalid.Argument")
	}
	if provider.Scopes, err = normalizeExtIDPScopes(provider.Scopes, yandex.DefaultScopes()); err != nil {
		return YandexProvider{}, err
	}
	return provider, nil
}

// normalizeVKIDProvider trims the values, applies the defaults and checks the limits.
func normalizeVKIDProvider(provider VKIDProvider) (_ VKIDProvider, err error) {
	if provider.Name, err = normalizeExtIDPName(provider.Name, domain.IDPTypeVKID); err != nil {
		return VKIDProvider{}, err
	}
	if provider.ClientID, err = normalizeExtIDPClientID(provider.ClientID); err != nil {
		return VKIDProvider{}, err
	}
	provider.ServiceToken = strings.TrimSpace(provider.ServiceToken)
	if utf8.RuneCountInString(provider.ServiceToken) > vkidMaxServiceTokenLength {
		return VKIDProvider{}, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Ct6nF1", "Errors.Invalid.Argument")
	}
	if provider.RemoveServiceToken && provider.ServiceToken != "" {
		return VKIDProvider{}, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cr3xM8", "Errors.Invalid.Argument")
	}
	if provider.Scopes, err = normalizeExtIDPScopes(provider.Scopes, vkidDefaultScopes); err != nil {
		return VKIDProvider{}, err
	}
	return provider, nil
}

func normalizeExtIDPName(name string, idpType domain.IDPType) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return idpType.DisplayName(), nil
	}
	if utf8.RuneCountInString(name) > extIDPMaxNameLength {
		return "", zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cn7hQ5", "Errors.Invalid.Argument")
	}
	return name, nil
}

func normalizeExtIDPClientID(clientID string) (string, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" || utf8.RuneCountInString(clientID) > extIDPMaxClientIDLength {
		return "", zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cc2pL9", "Errors.Invalid.Argument")
	}
	return clientID, nil
}

// normalizeExtIDPScopes returns a copy of the trimmed scopes, or of the defaults if there are none.
// The scopes are always stored, as a change event cannot express an empty list.
func normalizeExtIDPScopes(scopes, defaults []string) ([]string, error) {
	if len(scopes) == 0 {
		return slices.Clone(defaults), nil
	}
	if len(scopes) > extIDPMaxScopes {
		return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cp5mV3", "Errors.Invalid.Argument")
	}
	normalized := make([]string, len(scopes))
	for i, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" || utf8.RuneCountInString(scope) > extIDPMaxScopeLength {
			return nil, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cq8jR6", "Errors.Invalid.Argument")
		}
		normalized[i] = scope
	}
	return normalized, nil
}
