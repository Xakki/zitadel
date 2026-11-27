package domain

import "github.com/zitadel/zitadel/internal/crypto"

// Payloads of the fork identity providers. Their types are [IDPTypeYandex] and [IDPTypeVKID].

// Yandex is the payload of a Yandex ID identity provider.
type Yandex struct {
	ClientID     string              `json:"clientId"`
	ClientSecret *crypto.CryptoValue `json:"clientSecret"`
	Scopes       []string            `json:"scopes,omitempty"`
	// LegacyIDAttribute is the user info attribute which a migrated generic OAuth provider used as user ID.
	// It is empty if the ID attribute was already the Yandex user ID.
	LegacyIDAttribute string `json:"legacyIdAttribute,omitempty"`
}

type IDPYandex struct {
	*IdentityProvider
	Yandex
}

// VKID is the payload of a VK ID identity provider.
type VKID struct {
	ClientID string `json:"clientId"`
	// ServiceToken is only set for confidential VK ID applications.
	ServiceToken *crypto.CryptoValue `json:"serviceToken,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
}

type IDPVKID struct {
	*IdentityProvider
	VKID
}
