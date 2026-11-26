package idp

import (
	"slices"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

type OAuthIDPAddedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID                    string              `json:"id"`
	Name                  string              `json:"name,omitempty"`
	ClientID              string              `json:"clientId,omitempty"`
	ClientSecret          *crypto.CryptoValue `json:"clientSecret,omitempty"`
	AuthorizationEndpoint string              `json:"authorizationEndpoint,omitempty"`
	TokenEndpoint         string              `json:"tokenEndpoint,omitempty"`
	UserEndpoint          string              `json:"userEndpoint,omitempty"`
	Scopes                []string            `json:"scopes,omitempty"`
	IDAttribute           string              `json:"idAttribute,omitempty"`
	UsePKCE               bool                `json:"usePKCE,omitempty"`
	// Icon is the normalized data URI of the login button icon.
	Icon string `json:"icon,omitempty"`
	// FieldMapping is the optional custom mapping of the user info response.
	FieldMapping *OAuthFieldMapping `json:"fieldMapping,omitempty"`
	Options
}

// OAuthFieldMapping maps Zitadel user fields to ordered lists of JSON paths of the user info response.
type OAuthFieldMapping struct {
	Email             []string `json:"email,omitempty"`
	EmailVerified     []string `json:"emailVerified,omitempty"`
	GivenName         []string `json:"givenName,omitempty"`
	FamilyName        []string `json:"familyName,omitempty"`
	DisplayName       []string `json:"displayName,omitempty"`
	Nickname          []string `json:"nickname,omitempty"`
	PreferredUsername []string `json:"preferredUsername,omitempty"`
	Phone             []string `json:"phone,omitempty"`
	AvatarURL         []string `json:"avatarUrl,omitempty"`
	PreferredLanguage []string `json:"preferredLanguage,omitempty"`
}

// IsEmpty reports whether no path is configured for any field.
func (m *OAuthFieldMapping) IsEmpty() bool {
	return m == nil || len(m.Email) == 0 && len(m.EmailVerified) == 0 && len(m.GivenName) == 0 &&
		len(m.FamilyName) == 0 && len(m.DisplayName) == 0 && len(m.Nickname) == 0 &&
		len(m.PreferredUsername) == 0 && len(m.Phone) == 0 && len(m.AvatarURL) == 0 &&
		len(m.PreferredLanguage) == 0
}

// ToProvider converts the mapping for the OAuth provider; an empty mapping returns nil.
func (m *OAuthFieldMapping) ToProvider() *oauth.FieldMapping {
	if m.IsEmpty() {
		return nil
	}
	return &oauth.FieldMapping{
		Email:             m.Email,
		EmailVerified:     m.EmailVerified,
		GivenName:         m.GivenName,
		FamilyName:        m.FamilyName,
		DisplayName:       m.DisplayName,
		Nickname:          m.Nickname,
		PreferredUsername: m.PreferredUsername,
		Phone:             m.Phone,
		AvatarURL:         m.AvatarURL,
		PreferredLanguage: m.PreferredLanguage,
	}
}

// Equal reports whether both mappings configure the same paths; nil equals an empty mapping.
func (m *OAuthFieldMapping) Equal(o *OAuthFieldMapping) bool {
	if m.IsEmpty() || o.IsEmpty() {
		return m.IsEmpty() == o.IsEmpty()
	}
	return slices.Equal(m.Email, o.Email) && slices.Equal(m.EmailVerified, o.EmailVerified) &&
		slices.Equal(m.GivenName, o.GivenName) && slices.Equal(m.FamilyName, o.FamilyName) &&
		slices.Equal(m.DisplayName, o.DisplayName) && slices.Equal(m.Nickname, o.Nickname) &&
		slices.Equal(m.PreferredUsername, o.PreferredUsername) && slices.Equal(m.Phone, o.Phone) &&
		slices.Equal(m.AvatarURL, o.AvatarURL) && slices.Equal(m.PreferredLanguage, o.PreferredLanguage)
}

func NewOAuthIDPAddedEvent(
	base *eventstore.BaseEvent,
	id,
	name,
	clientID string,
	clientSecret *crypto.CryptoValue,
	authorizationEndpoint,
	tokenEndpoint,
	userEndpoint,
	idAttribute string,
	scopes []string,
	usePKCE bool,
	options Options,
) *OAuthIDPAddedEvent {
	return &OAuthIDPAddedEvent{
		BaseEvent:             *base,
		ID:                    id,
		Name:                  name,
		ClientID:              clientID,
		ClientSecret:          clientSecret,
		AuthorizationEndpoint: authorizationEndpoint,
		TokenEndpoint:         tokenEndpoint,
		UserEndpoint:          userEndpoint,
		Scopes:                scopes,
		IDAttribute:           idAttribute,
		UsePKCE:               usePKCE,
		Options:               options,
	}
}

func (e *OAuthIDPAddedEvent) Payload() interface{} {
	return e
}

func (e *OAuthIDPAddedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func OAuthIDPAddedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &OAuthIDPAddedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "IDP-Et1dq", "unable to unmarshal event")
	}

	return e, nil
}

type OAuthIDPChangedEvent struct {
	eventstore.BaseEvent `json:"-"`

	ID                    string              `json:"id"`
	Name                  *string             `json:"name,omitempty"`
	ClientID              *string             `json:"clientId,omitempty"`
	ClientSecret          *crypto.CryptoValue `json:"clientSecret,omitempty"`
	AuthorizationEndpoint *string             `json:"authorizationEndpoint,omitempty"`
	TokenEndpoint         *string             `json:"tokenEndpoint,omitempty"`
	UserEndpoint          *string             `json:"userEndpoint,omitempty"`
	Scopes                []string            `json:"scopes,omitempty"`
	IDAttribute           *string             `json:"idAttribute,omitempty"`
	UsePKCE               *bool               `json:"usePKCE,omitempty"`
	// Icon nil means unchanged, an empty string removes the icon.
	Icon *string `json:"icon,omitempty"`
	// FieldMapping nil means unchanged, a non-nil value replaces the mapping (an empty one removes it).
	FieldMapping *OAuthFieldMapping `json:"fieldMapping,omitempty"`
	OptionChanges
}

func NewOAuthIDPChangedEvent(
	base *eventstore.BaseEvent,
	id string,
	changes []OAuthIDPChanges,
) (*OAuthIDPChangedEvent, error) {
	if len(changes) == 0 {
		return nil, zerrors.ThrowPreconditionFailed(nil, "IDP-BH3dl", "Errors.NoChangesFound")
	}
	changedEvent := &OAuthIDPChangedEvent{
		BaseEvent: *base,
		ID:        id,
	}
	for _, change := range changes {
		change(changedEvent)
	}
	return changedEvent, nil
}

type OAuthIDPChanges func(*OAuthIDPChangedEvent)

func ChangeOAuthName(name string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.Name = &name
	}
}
func ChangeOAuthClientID(clientID string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.ClientID = &clientID
	}
}

func ChangeOAuthClientSecret(clientSecret *crypto.CryptoValue) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.ClientSecret = clientSecret
	}
}

func ChangeOAuthOptions(options OptionChanges) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.OptionChanges = options
	}
}

func ChangeOAuthAuthorizationEndpoint(authorizationEndpoint string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.AuthorizationEndpoint = &authorizationEndpoint
	}
}

func ChangeOAuthTokenEndpoint(tokenEndpoint string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.TokenEndpoint = &tokenEndpoint
	}
}

func ChangeOAuthUserEndpoint(userEndpoint string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.UserEndpoint = &userEndpoint
	}
}

func ChangeOAuthScopes(scopes []string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.Scopes = scopes
	}
}

func ChangeOAuthIDAttribute(idAttribute string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.IDAttribute = &idAttribute
	}
}

func ChangeOAuthUsePKCE(usePKCE bool) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.UsePKCE = &usePKCE
	}
}

func ChangeOAuthIcon(icon string) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		e.Icon = &icon
	}
}

func ChangeOAuthFieldMapping(mapping *OAuthFieldMapping) func(*OAuthIDPChangedEvent) {
	return func(e *OAuthIDPChangedEvent) {
		if mapping == nil {
			mapping = &OAuthFieldMapping{}
		}
		e.FieldMapping = mapping
	}
}

func (e *OAuthIDPChangedEvent) Payload() interface{} {
	return e
}

func (e *OAuthIDPChangedEvent) UniqueConstraints() []*eventstore.UniqueConstraint {
	return nil
}

func OAuthIDPChangedEventMapper(event eventstore.Event) (eventstore.Event, error) {
	e := &OAuthIDPChangedEvent{
		BaseEvent: *eventstore.BaseEventFromRepo(event),
	}

	err := event.Unmarshal(e)
	if err != nil {
		return nil, zerrors.ThrowInternal(err, "IDP-SAf3gw", "unable to unmarshal event")
	}

	return e, nil
}
