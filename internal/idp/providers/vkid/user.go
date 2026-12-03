package vkid

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
)

// usernamePrefix is used for the preferred username of users without an email.
const usernamePrefix = "vk_"

var (
	_ idp.User = (*User)(nil)

	userIDNumberRegexp = regexp.MustCompile(`^[0-9]+$`)
	birthdayRegexp     = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{4}$`)
	errUserIDType      = errors.New("user_id must be a string or an integer")
)

// UserID is the ID of a VK user. It can be unmarshalled from a JSON string or integer.
type UserID string

// UnmarshalJSON implements the [json.Unmarshaler] interface.
// The digits of a number are kept as they are, so large IDs do not lose precision.
func (id *UserID) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if string(data) == "null" {
		*id = ""
		return nil
	}
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return errUserIDType
		}
		*id = UserID(s)
		return nil
	}
	if !userIDNumberRegexp.Match(data) {
		return errUserIDType
	}
	*id = UserID(data)
	return nil
}

// isSet reports whether the ID identifies a user.
func (id UserID) isSet() bool {
	s := strings.TrimSpace(string(id))
	return s != "" && s != "0"
}

// User is a representation of the authenticated VK ID user and implements the [idp.User] interface.
// Which fields are returned depends on the granted scopes.
type User struct {
	UserID    UserID              `json:"user_id"`
	FirstName string              `json:"first_name,omitempty"`
	LastName  string              `json:"last_name,omitempty"`
	Email     domain.EmailAddress `json:"email,omitempty"`
	Phone     domain.PhoneNumber  `json:"phone,omitempty"`
	Avatar    string              `json:"avatar,omitempty"`
	// An invalid optional claim must not prevent authentication.
	Birthday json.RawMessage `json:"birthday,omitempty"`
	Sex      json.RawMessage `json:"sex,omitempty"`
	// Verified is the blue check mark of public figures. It says nothing about the email.
	Verified json.RawMessage `json:"verified,omitempty"`
}

func (u *User) UnmarshalJSON(data []byte) error {
	type user User
	var payload struct {
		*user
		Avatar json.RawMessage `json:"avatar"`
	}
	payload.user = (*user)(u)
	if err := json.Unmarshal(data, &payload); err != nil {
		return err
	}
	u.Avatar = ""
	_ = json.Unmarshal(payload.Avatar, &u.Avatar)
	return nil
}

// BirthdayDate returns a complete VK birthday as a calendar date, or an empty string.
func (u *User) BirthdayDate() string {
	var birthday string
	if json.Unmarshal(u.Birthday, &birthday) != nil || !birthdayRegexp.MatchString(birthday) {
		return ""
	}
	date, err := time.Parse("2.1.2006", birthday)
	if err != nil || date.Year() == 0 {
		return ""
	}
	return date.Format(time.DateOnly)
}

// Gender returns the gender represented by VK's numeric sex code.
func (u *User) Gender() domain.Gender {
	switch string(bytes.TrimSpace(u.Sex)) {
	case `1`, `"1"`:
		return domain.GenderFemale
	case `2`, `"2"`:
		return domain.GenderMale
	default:
		return domain.GenderUnspecified
	}
}

// ProfileAvatarURL returns a stored profile reference, not a URL approved for fetching.
func (u *User) ProfileAvatarURL() string {
	parsed, err := url.Parse(u.Avatar)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	return u.Avatar
}

// GetID is an implementation of the [idp.User] interface.
func (u *User) GetID() string {
	return string(u.UserID)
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
func (u *User) GetDisplayName() string {
	return strings.TrimSpace(u.FirstName + " " + u.LastName)
}

// GetNickname is an implementation of the [idp.User] interface.
// It returns an empty string because VK ID does not provide a nickname.
func (u *User) GetNickname() string {
	return ""
}

// GetPreferredUsername is an implementation of the [idp.User] interface.
// It returns the email, or "vk_<user_id>" if there is none.
func (u *User) GetPreferredUsername() string {
	if u.Email != "" {
		return string(u.Email)
	}
	return usernamePrefix + u.GetID()
}

// GetEmail is an implementation of the [idp.User] interface.
func (u *User) GetEmail() domain.EmailAddress {
	return u.Email
}

// IsEmailVerified is an implementation of the [idp.User] interface.
// It always returns false because VK ID does not state whether the email is verified.
// To trust the emails, [idp.AssumeEmailVerified] must be enabled on the identity provider.
func (u *User) IsEmailVerified() bool {
	return false
}

// GetPhone is an implementation of the [idp.User] interface.
func (u *User) GetPhone() domain.PhoneNumber {
	return u.Phone
}

// IsPhoneVerified is an implementation of the [idp.User] interface.
func (u *User) IsPhoneVerified() bool {
	return false
}

// GetPreferredLanguage is an implementation of the [idp.User] interface.
// It returns [language.Und] because VK ID does not provide the user's language.
func (u *User) GetPreferredLanguage() language.Tag {
	return language.Und
}

// GetAvatarURL is an implementation of the [idp.User] interface.
func (u *User) GetAvatarURL() string {
	return u.Avatar
}

// GetProfile is an implementation of the [idp.User] interface.
func (u *User) GetProfile() string {
	return ""
}
