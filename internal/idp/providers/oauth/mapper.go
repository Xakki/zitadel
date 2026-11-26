package oauth

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
)

var _ idp.User = (*UserMapper)(nil)

// UserMapper is an implementation of [idp.User].
// It can be used in ZITADEL actions to map the `RawInfo`
// If a [FieldMapping] is configured, the user fields are resolved from the `RawInfo`.
type UserMapper struct {
	idAttribute  string
	fieldMapping *FieldMapping
	RawInfo      map[string]interface{}
}

// UserMapperOption configures the [UserMapper].
type UserMapperOption func(*UserMapper)

// WithFieldMapping resolves the user fields from the `RawInfo` using the provided mapping.
// An empty or nil mapping keeps the default behavior.
func WithFieldMapping(mapping *FieldMapping) UserMapperOption {
	return func(u *UserMapper) {
		if mapping.IsEmpty() {
			return
		}
		u.fieldMapping = mapping
	}
}

func NewUserMapper(idAttribute string, opts ...UserMapperOption) *UserMapper {
	u := &UserMapper{
		idAttribute: idAttribute,
		RawInfo:     make(map[string]interface{}),
	}
	for _, opt := range opts {
		opt(u)
	}
	return u
}

func (u *UserMapper) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, &u.RawInfo)
}

// GetID is an implementation of the [idp.User] interface.
// If the id attribute is not a key of the response, it is resolved as dotted path (e.g. `user.id`).
// A path must resolve to a scalar value, objects and arrays result in an empty id.
func (u *UserMapper) GetID() string {
	id, ok := u.RawInfo[u.idAttribute]
	if !ok {
		id, ok = lookupPath(u.RawInfo, u.idAttribute)
		if !ok {
			return ""
		}
		if s, isString := id.(string); isString {
			return s
		}
		return scalarString(id)
	}
	switch i := id.(type) {
	case string:
		return i
	case int:
		return strconv.Itoa(i)
	case float64:
		return strconv.FormatFloat(i, 'f', -1, 64)
	default:
		return fmt.Sprint(i)
	}
}

// GetFirstName is an implementation of the [idp.User] interface.
func (u *UserMapper) GetFirstName() string {
	if u.fieldMapping == nil {
		return ""
	}
	return u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.GivenName)
}

// GetLastName is an implementation of the [idp.User] interface.
// With a configured mapping it falls back to the display name, the preferred username
// and the nickname if no family name is returned.
func (u *UserMapper) GetLastName() string {
	if u.fieldMapping == nil {
		return ""
	}
	m := u.fieldMapping
	for _, paths := range [][]string{m.FamilyName, m.DisplayName, m.PreferredUsername, m.Nickname} {
		if value := m.resolveString(u.RawInfo, paths); value != "" {
			return value
		}
	}
	return ""
}

// GetDisplayName is an implementation of the [idp.User] interface.
func (u *UserMapper) GetDisplayName() string {
	if u.fieldMapping == nil {
		return ""
	}
	return u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.DisplayName)
}

// GetNickname is an implementation of the [idp.User] interface.
func (u *UserMapper) GetNickname() string {
	if u.fieldMapping == nil {
		return ""
	}
	return u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.Nickname)
}

// GetPreferredUsername is an implementation of the [idp.User] interface.
func (u *UserMapper) GetPreferredUsername() string {
	if u.fieldMapping == nil {
		return ""
	}
	return u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.PreferredUsername)
}

// GetEmail is an implementation of the [idp.User] interface.
func (u *UserMapper) GetEmail() domain.EmailAddress {
	if u.fieldMapping == nil {
		return ""
	}
	return domain.EmailAddress(u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.Email))
}

// IsEmailVerified is an implementation of the [idp.User] interface.
func (u *UserMapper) IsEmailVerified() bool {
	if u.fieldMapping == nil {
		return false
	}
	return u.fieldMapping.resolveBool(u.RawInfo, u.fieldMapping.EmailVerified)
}

// GetPhone is an implementation of the [idp.User] interface.
func (u *UserMapper) GetPhone() domain.PhoneNumber {
	if u.fieldMapping == nil {
		return ""
	}
	return domain.PhoneNumber(u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.Phone))
}

// IsPhoneVerified is an implementation of the [idp.User] interface.
func (u *UserMapper) IsPhoneVerified() bool {
	return false
}

// GetPreferredLanguage is an implementation of the [idp.User] interface.
func (u *UserMapper) GetPreferredLanguage() language.Tag {
	if u.fieldMapping == nil {
		return language.Und
	}
	value := u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.PreferredLanguage)
	if value == "" {
		return language.Und
	}
	tag, err := language.Parse(value)
	if err != nil {
		return language.Und
	}
	return tag
}

// GetAvatarURL is an implementation of the [idp.User] interface.
func (u *UserMapper) GetAvatarURL() string {
	if u.fieldMapping == nil {
		return ""
	}
	return u.fieldMapping.resolveString(u.RawInfo, u.fieldMapping.AvatarURL)
}

// GetProfile is an implementation of the [idp.User] interface.
func (u *UserMapper) GetProfile() string {
	return ""
}

// FieldMapping defines, per user field, an ordered list of JSON paths into the user info response.
// A path uses dotted syntax with numeric array indexes (e.g. `emails.0.value`).
// Each path is first tried as a literal key, then split on dots.
// The first path resolving to a non-empty value wins.
type FieldMapping struct {
	Email             []string
	EmailVerified     []string
	GivenName         []string
	FamilyName        []string
	DisplayName       []string
	Nickname          []string
	PreferredUsername []string
	Phone             []string
	AvatarURL         []string
	PreferredLanguage []string
}

// IsEmpty reports whether no path is configured for any field.
func (m *FieldMapping) IsEmpty() bool {
	return m == nil || len(m.Email) == 0 && len(m.EmailVerified) == 0 && len(m.GivenName) == 0 &&
		len(m.FamilyName) == 0 && len(m.DisplayName) == 0 && len(m.Nickname) == 0 &&
		len(m.PreferredUsername) == 0 && len(m.Phone) == 0 && len(m.AvatarURL) == 0 &&
		len(m.PreferredLanguage) == 0
}

// resolveString returns the first non-empty scalar value of the paths.
func (m *FieldMapping) resolveString(raw map[string]interface{}, paths []string) string {
	for _, path := range paths {
		value, ok := lookupPath(raw, path)
		if !ok {
			continue
		}
		if s := scalarString(value); s != "" {
			return s
		}
	}
	return ""
}

// resolveBool returns the first value of the paths that can be interpreted as a boolean.
func (m *FieldMapping) resolveBool(raw map[string]interface{}, paths []string) bool {
	for _, path := range paths {
		value, ok := lookupPath(raw, path)
		if !ok {
			continue
		}
		switch v := value.(type) {
		case bool:
			return v
		case float64:
			return v != 0
		case json.Number:
			f, err := v.Float64()
			if err == nil {
				return f != 0
			}
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err == nil {
				return b
			}
		}
	}
	return false
}

// lookupPath resolves the path in the value.
// The remaining path is first tried as literal key of an object, then split on each dot.
func lookupPath(value interface{}, path string) (interface{}, bool) {
	if path == "" {
		return nil, false
	}
	switch v := value.(type) {
	case map[string]interface{}:
		if child, ok := v[path]; ok {
			return child, true
		}
		for i := 0; i < len(path); i++ {
			if path[i] != '.' {
				continue
			}
			child, ok := v[path[:i]]
			if !ok {
				continue
			}
			if resolved, ok := lookupPath(child, path[i+1:]); ok {
				return resolved, true
			}
		}
	case []interface{}:
		key, rest, _ := strings.Cut(path, ".")
		index, err := strconv.Atoi(key)
		if err != nil || index < 0 || index >= len(v) {
			return nil, false
		}
		if rest == "" {
			return v[index], true
		}
		return lookupPath(v[index], rest)
	}
	return nil, false
}

// scalarString converts scalar JSON values to a trimmed string; objects, arrays and null return an empty string.
func scalarString(value interface{}) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	default:
		return ""
	}
}
