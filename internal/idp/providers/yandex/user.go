package yandex

import (
	"encoding/json"

	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
)

const avatarURLPrefix = "https://avatars.yandex.net/get-yapic/"

// avatarSize is the 200x200 pixel variant of an avatar.
const avatarSize = "islands-200"

var _ idp.User = (*User)(nil)

// User is a representation of the authenticated Yandex ID user and implements the [idp.User] interface.
// Which fields are returned depends on the granted scopes.
//
// https://yandex.ru/dev/id/doc/en/user-information
type User struct {
	ID              string              `json:"id"`
	Login           string              `json:"login,omitempty"`
	ClientID        string              `json:"client_id,omitempty"`
	PSUID           string              `json:"psuid,omitempty"`
	Emails          []string            `json:"emails,omitempty"`
	DefaultEmail    domain.EmailAddress `json:"default_email,omitempty"`
	FirstName       string              `json:"first_name,omitempty"`
	LastName        string              `json:"last_name,omitempty"`
	DisplayName     string              `json:"display_name,omitempty"`
	RealName        string              `json:"real_name,omitempty"`
	Sex             string              `json:"sex,omitempty"`
	DefaultPhone    *Phone              `json:"default_phone,omitempty"`
	DefaultAvatarID string              `json:"default_avatar_id,omitempty"`
	IsAvatarEmpty   bool                `json:"is_avatar_empty,omitempty"`
}

// Phone is the default phone number of a [User].
type Phone struct {
	// ID is not used, so its type is not restricted.
	ID     json.RawMessage    `json:"id,omitempty"`
	Number domain.PhoneNumber `json:"number,omitempty"`
}

// GetID is an implementation of the [idp.User] interface.
func (u *User) GetID() string {
	return u.ID
}

// GetFirstName is an implementation of the [idp.User] interface.
func (u *User) GetFirstName() string {
	return u.FirstName
}

// GetLastName is an implementation of the [idp.User] interface.
func (u *User) GetLastName() string {
	return u.LastName
}

// GetDisplayName is an implementation of the [idp.User] interface.
// It falls back to the real name if there is no display name.
func (u *User) GetDisplayName() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.RealName
}

// GetNickname is an implementation of the [idp.User] interface
// returning the login name of the Yandex user.
func (u *User) GetNickname() string {
	return u.Login
}

// GetPreferredUsername is an implementation of the [idp.User] interface
// returning the login name of the Yandex user.
func (u *User) GetPreferredUsername() string {
	return u.Login
}

// GetEmail is an implementation of the [idp.User] interface.
// It falls back to the first email if there is no default email.
func (u *User) GetEmail() domain.EmailAddress {
	if u.DefaultEmail != "" {
		return u.DefaultEmail
	}
	if len(u.Emails) > 0 {
		return domain.EmailAddress(u.Emails[0])
	}
	return ""
}

// IsEmailVerified is an implementation of the [idp.User] interface.
// Yandex is trusted, so every returned email counts as verified,
// although Yandex does not state this in its documentation.
func (u *User) IsEmailVerified() bool {
	return u.GetEmail() != ""
}

// GetPhone is an implementation of the [idp.User] interface.
func (u *User) GetPhone() domain.PhoneNumber {
	if u.DefaultPhone == nil {
		return ""
	}
	return u.DefaultPhone.Number
}

// IsPhoneVerified is an implementation of the [idp.User] interface.
func (u *User) IsPhoneVerified() bool {
	return false
}

// GetPreferredLanguage is an implementation of the [idp.User] interface.
// It returns [language.Und] because Yandex does not provide the user's language.
func (u *User) GetPreferredLanguage() language.Tag {
	return language.Und
}

// GetAvatarURL is an implementation of the [idp.User] interface.
func (u *User) GetAvatarURL() string {
	if u.IsAvatarEmpty || u.DefaultAvatarID == "" {
		return ""
	}
	return avatarURLPrefix + u.DefaultAvatarID + "/" + avatarSize
}

// GetProfile is an implementation of the [idp.User] interface.
func (u *User) GetProfile() string {
	return ""
}
