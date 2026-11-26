package oauth

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/domain"
)

type mappedUser struct {
	ID                string
	FirstName         string
	LastName          string
	DisplayName       string
	Nickname          string
	PreferredUsername string
	Email             domain.EmailAddress
	EmailVerified     bool
	Phone             domain.PhoneNumber
	AvatarURL         string
	PreferredLanguage language.Tag
}

func mapUser(t *testing.T, idAttribute string, mapping *FieldMapping, rawInfo string) mappedUser {
	t.Helper()
	user := NewUserMapper(idAttribute, WithFieldMapping(mapping))
	require.NoError(t, json.Unmarshal([]byte(rawInfo), user))
	return mappedUser{
		ID:                user.GetID(),
		FirstName:         user.GetFirstName(),
		LastName:          user.GetLastName(),
		DisplayName:       user.GetDisplayName(),
		Nickname:          user.GetNickname(),
		PreferredUsername: user.GetPreferredUsername(),
		Email:             user.GetEmail(),
		EmailVerified:     user.IsEmailVerified(),
		Phone:             user.GetPhone(),
		AvatarURL:         user.GetAvatarURL(),
		PreferredLanguage: user.GetPreferredLanguage(),
	}
}

const (
	yandexUserInfo = `{
	"id": "1000034426",
	"login": "ivan",
	"client_id": "4760187d81bc4b7799476b42b5103713",
	"display_name": "Ivan",
	"real_name": "Ivan Ivanov",
	"first_name": "Ivan",
	"last_name": "Ivanov",
	"sex": "male",
	"default_email": "test@yandex.ru",
	"emails": ["test@yandex.ru", "other-test@yandex.ru"],
	"default_avatar_id": "131652443",
	"is_avatar_empty": false,
	"default_phone": {"id": 12345678, "number": "+79037659418"},
	"psuid": "1.AAceCw.tbHgw5DtJ9_zeqPrk-Ba2w.qPWSRC5v2t2IaksPJgnge"
}`
	vkUserInfo = `{
	"user": {
		"user_id": 1234567890,
		"first_name": "Ivan",
		"last_name": "",
		"phone": "79991234567",
		"avatar": "https://pp.userapi.com/60tZWMo4SmwcploUVl9XEt8ufnTTvDUmQ6Bj1g/mmv1pcj63C4.png",
		"email": "ivan_i123@vk.ru",
		"sex": 2,
		"verified": false,
		"birthday": "01.01.2000"
	}
}`
)

var (
	yandexMapping = &FieldMapping{
		Email:             []string{"default_email", "emails.0"},
		GivenName:         []string{"first_name"},
		FamilyName:        []string{"last_name"},
		DisplayName:       []string{"real_name", "display_name"},
		Nickname:          []string{"display_name"},
		PreferredUsername: []string{"login"},
		Phone:             []string{"default_phone.number"},
	}
	vkMapping = &FieldMapping{
		Email:             []string{"user.email"},
		EmailVerified:     []string{"user.verified"},
		GivenName:         []string{"user.first_name"},
		FamilyName:        []string{"user.last_name"},
		Phone:             []string{"user.phone"},
		AvatarURL:         []string{"user.avatar"},
		PreferredUsername: []string{"user.email"},
	}
)

func TestUserMapper_FieldMapping(t *testing.T) {
	tests := []struct {
		name        string
		idAttribute string
		mapping     *FieldMapping
		rawInfo     string
		want        mappedUser
	}{
		{
			name:        "no mapping keeps previous behavior",
			idAttribute: "id",
			mapping:     nil,
			rawInfo:     yandexUserInfo,
			want: mappedUser{
				ID:                "1000034426",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "vk nested id without mapping",
			idAttribute: "user.user_id",
			mapping:     nil,
			rawInfo:     vkUserInfo,
			want: mappedUser{
				ID:                "1234567890",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "vk nested id with empty mapping",
			idAttribute: "user.user_id",
			mapping:     &FieldMapping{},
			rawInfo:     vkUserInfo,
			want: mappedUser{
				ID:                "1234567890",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "nested id object is not used",
			idAttribute: "user.id",
			mapping:     nil,
			rawInfo:     `{"user": {"id": {"value": 1}}}`,
			want: mappedUser{
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "nested id array is not used",
			idAttribute: "user.id",
			mapping:     nil,
			rawInfo:     `{"user": {"id": [1, 2]}}`,
			want: mappedUser{
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "nested id null is empty",
			idAttribute: "user.id",
			mapping:     nil,
			rawInfo:     `{"user": {"id": null}}`,
			want: mappedUser{
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "nested array index id",
			idAttribute: "accounts.0.id",
			mapping:     nil,
			rawInfo:     `{"accounts": [{"id": "abc"}]}`,
			want: mappedUser{
				ID:                "abc",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "yandex flat json",
			idAttribute: "id",
			mapping:     yandexMapping,
			rawInfo:     yandexUserInfo,
			want: mappedUser{
				ID:                "1000034426",
				FirstName:         "Ivan",
				LastName:          "Ivanov",
				DisplayName:       "Ivan Ivanov",
				Nickname:          "Ivan",
				PreferredUsername: "ivan",
				Email:             "test@yandex.ru",
				Phone:             "+79037659418",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "yandex array index fallback",
			idAttribute: "id",
			mapping:     yandexMapping,
			rawInfo:     `{"id": 42, "default_email": "", "emails": ["second@yandex.ru"], "first_name": "Ivan", "last_name": "Ivanov"}`,
			want: mappedUser{
				ID:                "42",
				FirstName:         "Ivan",
				LastName:          "Ivanov",
				Email:             "second@yandex.ru",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "vk nested json with empty family name falls back to preferred username",
			idAttribute: "user.user_id",
			mapping:     vkMapping,
			rawInfo:     vkUserInfo,
			want: mappedUser{
				ID:                "1234567890",
				FirstName:         "Ivan",
				LastName:          "ivan_i123@vk.ru",
				PreferredUsername: "ivan_i123@vk.ru",
				Email:             "ivan_i123@vk.ru",
				EmailVerified:     false,
				Phone:             "79991234567",
				AvatarURL:         "https://pp.userapi.com/60tZWMo4SmwcploUVl9XEt8ufnTTvDUmQ6Bj1g/mmv1pcj63C4.png",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "family name falls back to display name first",
			idAttribute: "id",
			mapping: &FieldMapping{
				GivenName:         []string{"given"},
				FamilyName:        []string{"family"},
				DisplayName:       []string{"display"},
				PreferredUsername: []string{"username"},
				Nickname:          []string{"nick"},
			},
			rawInfo: `{"id": "1", "given": "Ivan", "family": null, "display": "Ivan the Great", "username": "ivan", "nick": "vanya"}`,
			want: mappedUser{
				ID:                "1",
				FirstName:         "Ivan",
				LastName:          "Ivan the Great",
				DisplayName:       "Ivan the Great",
				Nickname:          "vanya",
				PreferredUsername: "ivan",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "family name falls back to nickname last",
			idAttribute: "id",
			mapping: &FieldMapping{
				FamilyName: []string{"family"},
				Nickname:   []string{"nick"},
			},
			rawInfo: `{"id": "1", "nick": "vanya"}`,
			want: mappedUser{
				ID:                "1",
				LastName:          "vanya",
				Nickname:          "vanya",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "literal dotted key wins over nested path",
			idAttribute: "id",
			mapping: &FieldMapping{
				Email: []string{"user.email"},
			},
			rawInfo: `{"id": "1", "user.email": "literal@example.com", "user": {"email": "nested@example.com"}}`,
			want: mappedUser{
				ID:                "1",
				Email:             "literal@example.com",
				PreferredLanguage: language.Und,
			},
		},
		{
			name:        "null and wrong types are skipped",
			idAttribute: "id",
			mapping: &FieldMapping{
				Email:             []string{"email", "emails", "contact", "emails.5", "emails.x", "mail"},
				EmailVerified:     []string{"verified_obj", "verified_str"},
				GivenName:         []string{"name.first", "first"},
				PreferredLanguage: []string{"locale"},
				AvatarURL:         []string{"avatar.url"},
			},
			rawInfo: `{
	"id": "1",
	"email": null,
	"emails": ["a@example.com"],
	"contact": {"email": "x@example.com"},
	"mail": "mail@example.com",
	"verified_obj": {"value": true},
	"verified_str": "true",
	"name": "not an object",
	"first": 123,
	"locale": "de-CH",
	"avatar": ["not", "an", "object"]
}`,
			want: mappedUser{
				ID:                "1",
				FirstName:         "123",
				Email:             "mail@example.com",
				EmailVerified:     true,
				PreferredLanguage: language.MustParse("de-CH"),
			},
		},
		{
			name:        "invalid language is undefined",
			idAttribute: "id",
			mapping: &FieldMapping{
				PreferredLanguage: []string{"locale"},
				EmailVerified:     []string{"verified"},
			},
			rawInfo: `{"id": "1", "locale": "not a language!", "verified": 1}`,
			want: mappedUser{
				ID:                "1",
				EmailVerified:     true,
				PreferredLanguage: language.Und,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, mapUser(t, tt.idAttribute, tt.mapping, tt.rawInfo))
		})
	}
}

func TestUserMapper_RawInfoFormatUnchanged(t *testing.T) {
	user := NewUserMapper("id", WithFieldMapping(yandexMapping))
	require.NoError(t, json.Unmarshal([]byte(`{"id":"1","first_name":"Ivan"}`), user))
	data, err := json.Marshal(user)
	require.NoError(t, err)
	assert.JSONEq(t, `{"RawInfo":{"id":"1","first_name":"Ivan"}}`, string(data))
}
