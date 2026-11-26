package idp

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthIDPAddedEvent_BackwardCompatibility(t *testing.T) {
	// payload as stored before icon, field mapping and assume email verified existed
	old := `{"id":"idp-id","name":"name","clientId":"client","authorizationEndpoint":"auth","tokenEndpoint":"token","userEndpoint":"user","scopes":["profile"],"idAttribute":"id","isCreationAllowed":true,"autoLinkingOption":1}`
	e := new(OAuthIDPAddedEvent)
	require.NoError(t, json.Unmarshal([]byte(old), e))
	assert.Equal(t, "idp-id", e.ID)
	assert.Equal(t, "id", e.IDAttribute)
	assert.True(t, e.IsCreationAllowed)
	assert.False(t, e.AssumeEmailVerified)
	assert.Empty(t, e.Icon)
	assert.Nil(t, e.FieldMapping)

	// unset new fields are not written, so new events of old clients look exactly like before
	data, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "icon")
	assert.NotContains(t, string(data), "fieldMapping")
	assert.NotContains(t, string(data), "assumeEmailVerified")
}

func TestOAuthIDPAddedEvent_IconFieldMapping(t *testing.T) {
	e := &OAuthIDPAddedEvent{
		ID:   "idp-id",
		Icon: "data:image/svg+xml;base64,PHN2Zy8+",
		FieldMapping: &OAuthFieldMapping{
			Email:             []string{"default_email"},
			EmailVerified:     []string{"verified"},
			GivenName:         []string{"first_name"},
			FamilyName:        []string{"last_name"},
			DisplayName:       []string{"display_name"},
			Nickname:          []string{"nick"},
			PreferredUsername: []string{"login"},
			Phone:             []string{"phone.number"},
			AvatarURL:         []string{"avatar"},
			PreferredLanguage: []string{"locale"},
		},
		Options: Options{AssumeEmailVerified: true},
	}
	data, err := json.Marshal(e)
	require.NoError(t, err)
	assert.JSONEq(t, `{
	"id": "idp-id",
	"icon": "data:image/svg+xml;base64,PHN2Zy8+",
	"fieldMapping": {
		"email": ["default_email"],
		"emailVerified": ["verified"],
		"givenName": ["first_name"],
		"familyName": ["last_name"],
		"displayName": ["display_name"],
		"nickname": ["nick"],
		"preferredUsername": ["login"],
		"phone": ["phone.number"],
		"avatarUrl": ["avatar"],
		"preferredLanguage": ["locale"]
	},
	"assumeEmailVerified": true
}`, string(data))

	got := new(OAuthIDPAddedEvent)
	require.NoError(t, json.Unmarshal(data, got))
	assert.Equal(t, e.Icon, got.Icon)
	assert.Equal(t, e.FieldMapping, got.FieldMapping)
	assert.True(t, got.AssumeEmailVerified)
}

func TestOAuthIDPChangedEvent_IconFieldMapping(t *testing.T) {
	tests := []struct {
		name        string
		changes     []OAuthIDPChanges
		wantJSON    string
		wantIcon    *string
		wantMapping *OAuthFieldMapping
	}{
		{
			name:     "unchanged",
			changes:  []OAuthIDPChanges{ChangeOAuthName("name")},
			wantJSON: `{"id":"idp-id","name":"name"}`,
		},
		{
			name:        "cleared",
			changes:     []OAuthIDPChanges{ChangeOAuthIcon(""), ChangeOAuthFieldMapping(nil)},
			wantJSON:    `{"id":"idp-id","icon":"","fieldMapping":{}}`,
			wantIcon:    new(string),
			wantMapping: &OAuthFieldMapping{},
		},
		{
			name: "replaced",
			changes: []OAuthIDPChanges{
				ChangeOAuthIcon("data:image/png;base64,iVBORw0KGgo="),
				ChangeOAuthFieldMapping(&OAuthFieldMapping{Email: []string{"mail"}}),
			},
			wantJSON:    `{"id":"idp-id","icon":"data:image/png;base64,iVBORw0KGgo=","fieldMapping":{"email":["mail"]}}`,
			wantIcon:    func() *string { s := "data:image/png;base64,iVBORw0KGgo="; return &s }(),
			wantMapping: &OAuthFieldMapping{Email: []string{"mail"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &OAuthIDPChangedEvent{ID: "idp-id"}
			for _, change := range tt.changes {
				change(e)
			}
			data, err := json.Marshal(e)
			require.NoError(t, err)
			assert.JSONEq(t, tt.wantJSON, string(data))

			got := new(OAuthIDPChangedEvent)
			require.NoError(t, json.Unmarshal(data, got))
			assert.Equal(t, tt.wantIcon, got.Icon)
			assert.Equal(t, tt.wantMapping, got.FieldMapping)
			if tt.wantMapping != nil {
				assert.Equal(t, tt.wantMapping.IsEmpty(), got.FieldMapping.IsEmpty())
			}
		})
	}
}

func TestOIDCIDPEvents_Icon(t *testing.T) {
	old := new(OIDCIDPAddedEvent)
	require.NoError(t, json.Unmarshal([]byte(`{"id":"idp-id","name":"name","issuer":"issuer","clientId":"client","clientSecret":null}`), old))
	assert.Empty(t, old.Icon)

	changed := &OIDCIDPChangedEvent{ID: "idp-id"}
	ChangeOIDCIcon("")(changed)
	data, err := json.Marshal(changed)
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"idp-id","icon":""}`, string(data))

	got := new(OIDCIDPChangedEvent)
	require.NoError(t, json.Unmarshal([]byte(`{"id":"idp-id","name":"new"}`), got))
	assert.Nil(t, got.Icon)
}

func TestOAuthFieldMapping_Equal(t *testing.T) {
	var nilMapping *OAuthFieldMapping
	assert.True(t, nilMapping.Equal(&OAuthFieldMapping{}))
	assert.True(t, (&OAuthFieldMapping{Email: []string{"a"}}).Equal(&OAuthFieldMapping{Email: []string{"a"}}))
	assert.False(t, (&OAuthFieldMapping{Email: []string{"a"}}).Equal(&OAuthFieldMapping{Email: []string{"a", "b"}}))
	assert.False(t, nilMapping.Equal(&OAuthFieldMapping{Phone: []string{"a"}}))
	assert.Nil(t, nilMapping.ToProvider())
	assert.Equal(t, []string{"a"}, (&OAuthFieldMapping{AvatarURL: []string{"a"}}).ToProvider().AvatarURL)
}

func TestOptions_AssumeEmailVerifiedChanges(t *testing.T) {
	current := Options{}
	changes := current.Changes(Options{AssumeEmailVerified: true})
	require.NotNil(t, changes.AssumeEmailVerified)
	assert.True(t, *changes.AssumeEmailVerified)
	assert.False(t, changes.IsZero())

	current.ReduceChanges(changes)
	assert.True(t, current.AssumeEmailVerified)
	unchanged := current.Changes(Options{AssumeEmailVerified: true})
	assert.True(t, unchanged.IsZero())
}
