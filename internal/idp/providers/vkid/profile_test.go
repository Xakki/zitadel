package vkid

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/domain"
)

func TestUser_Profile(t *testing.T) {
	const avatar = "https://cdn.example.com/photo.jpg?size=200"
	for _, tt := range []struct {
		name, claims, birthdate, avatar string
		gender                          domain.Gender
	}{
		{name: "full", claims: `,"birthday":"29.02.2000","sex":2,"avatar":"` + avatar + `"`, birthdate: "2000-02-29", avatar: avatar, gender: domain.GenderMale},
		{name: "unpadded date and string code", claims: `,"birthday":"3.4.2001","sex":"1"`, birthdate: "2001-04-03", gender: domain.GenderFemale},
		{name: "missing"},
		{name: "null", claims: `,"birthday":null,"sex":null,"avatar":null`},
		{name: "wrong types", claims: `,"birthday":20200101,"sex":true,"avatar":[]`},
		{name: "partial date", claims: `,"birthday":"03.04","sex":0,"avatar":"http://cdn.example.com/photo.jpg"`},
		{name: "invalid calendar date", claims: `,"birthday":"29.02.2001","sex":3,"avatar":"//cdn.example.com/photo.jpg"`},
		{name: "zero year", claims: `,"birthday":"03.04.0000","sex":"female","avatar":"https://user@cdn.example.com/photo.jpg"`},
		{name: "noncanonical date", claims: `,"birthday":"2000-01-01","sex":2.0,"avatar":"https:///no-host"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var profile User
			require.NoError(t, json.Unmarshal([]byte(`{"user_id":42,"last_name":"Surname"`+tt.claims+`}`), &profile))
			require.Equal(t, "42", profile.GetID())
			require.Equal(t, "Surname", profile.GetLastName())
			require.Equal(t, tt.birthdate, profile.BirthdayDate())
			require.Equal(t, tt.gender, profile.Gender())
			require.Equal(t, tt.avatar, profile.ProfileAvatarURL())
		})
	}
}
