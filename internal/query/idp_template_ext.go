package query

import (
	"encoding/json"

	v3_domain "github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/query/projection"
)

// Settings of the fork identity providers, stored in the shared sub table [projection.IDPTemplateExtTable].
// Secrets are returned encrypted, as for the other providers. APIs must never return them.

// YandexIDPTemplate are the settings of a Yandex ID provider ([domain.IDPTypeYandex]).
type YandexIDPTemplate struct {
	IDPID        string
	ClientID     string
	ClientSecret *crypto.CryptoValue
	Scopes       database.TextArray[string]
	// LegacyIDAttribute is only set for a migrated generic OAuth provider, see [v3_domain.Yandex].
	LegacyIDAttribute string
}

// VKIDIDPTemplate are the settings of a VK ID provider ([domain.IDPTypeVKID]).
type VKIDIDPTemplate struct {
	IDPID    string
	ClientID string
	// ServiceToken is nil for a public VK ID application.
	ServiceToken *crypto.CryptoValue
	Scopes       database.TextArray[string]
}

var (
	extIdpTemplateTable = table{
		name:          projection.IDPTemplateExtTable,
		instanceIDCol: projection.IDPTemplateExtInstanceIDCol,
	}
	ExtIDPIDCol = Column{
		name:  projection.IDPTemplateExtIDCol,
		table: extIdpTemplateTable,
	}
	ExtIDPInstanceIDCol = Column{
		name:  projection.IDPTemplateExtInstanceIDCol,
		table: extIdpTemplateTable,
	}
	ExtIDPConfigCol = Column{
		name:  projection.IDPTemplateExtConfigCol,
		table: extIdpTemplateTable,
	}
)

// scanExtTemplate sets the settings of a fork identity provider on t, according to the type of t.
// The ID and the type of t must already be scanned.
// raw is the config column, which is nil if the provider has no row in the sub table.
// Providers of other types are never changed.
func scanExtTemplate(t *IDPTemplate, raw []byte) error {
	if len(raw) == 0 || !domain.IsExtIDPType(t.Type) {
		return nil
	}
	switch t.Type {
	case domain.IDPTypeYandex:
		config := new(v3_domain.Yandex)
		if err := json.Unmarshal(raw, config); err != nil {
			return err
		}
		t.YandexIDPTemplate = &YandexIDPTemplate{
			IDPID:             t.ID,
			ClientID:          config.ClientID,
			ClientSecret:      config.ClientSecret,
			Scopes:            config.Scopes,
			LegacyIDAttribute: config.LegacyIDAttribute,
		}
	case domain.IDPTypeVKID:
		config := new(v3_domain.VKID)
		if err := json.Unmarshal(raw, config); err != nil {
			return err
		}
		t.VKIDIDPTemplate = &VKIDIDPTemplate{
			IDPID:        t.ID,
			ClientID:     config.ClientID,
			ServiceToken: config.ServiceToken,
			Scopes:       config.Scopes,
		}
	}
	return nil
}
