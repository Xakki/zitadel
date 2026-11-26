package yandex

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func authURLOf(t *testing.T, session idp.Session) *url.URL {
	t.Helper()
	auth, err := session.GetAuth(context.Background())
	require.NoError(t, err)
	redirect, ok := auth.(*idp.RedirectAuth)
	require.True(t, ok)
	parsed, err := url.Parse(redirect.RedirectURL)
	require.NoError(t, err)
	return parsed
}

// T-YA-1
func TestProvider_BeginAuth(t *testing.T) {
	tests := []struct {
		name   string
		scopes []string
		params []idp.Parameter
		want   url.Values
	}{
		{
			name: "default scopes",
			want: url.Values{
				"scope":  {"login:email login:info"},
				"prompt": {"select_account"},
			},
		},
		{
			name:   "configured scopes",
			scopes: []string{"login:email", "login:info", "login:avatar"},
			want: url.Values{
				"scope":  {"login:email login:info login:avatar"},
				"prompt": {"select_account"},
			},
		},
		{
			name:   "login hint",
			params: []idp.Parameter{idp.LoginHintParam("user@example.com"), idp.UserAgentID("agent")},
			want: url.Values{
				"scope":      {"login:email login:info"},
				"login_hint": {"user@example.com"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := New("clientID", "clientSecret", "https://zitadel.example.com/idps/callback", tt.scopes, http.DefaultClient)
			require.NoError(t, err)

			session, err := provider.BeginAuth(context.Background(), "testState", tt.params...)
			require.NoError(t, err)

			verifier, ok := session.PersistentParameters()[oauth.CodeVerifier].(string)
			require.True(t, ok, "PKCE must always be used")
			assert.Len(t, verifier, 43)

			authURL := authURLOf(t, session)
			assert.Equal(t, "https://oauth.yandex.com/authorize", authURL.Scheme+"://"+authURL.Host+authURL.Path)

			want := url.Values{
				"client_id":             {"clientID"},
				"redirect_uri":          {"https://zitadel.example.com/idps/callback"},
				"response_type":         {"code"},
				"state":                 {"testState"},
				"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
				"code_challenge_method": {"S256"},
			}
			for key, value := range tt.want {
				want[key] = value
			}
			assert.Equal(t, want, authURL.Query())
			assert.NotContains(t, authURL.String(), "clientSecret")
			assert.NotContains(t, authURL.String(), verifier)
		})
	}
}

func TestProvider_Options(t *testing.T) {
	provider, err := New("clientID", "clientSecret", "redirectURI", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "Yandex", provider.Name())
	assert.False(t, provider.IsLinkingAllowed())
	assert.False(t, provider.IsCreationAllowed())
	assert.False(t, provider.IsAutoCreation())
	assert.False(t, provider.IsAutoUpdate())
	assert.True(t, provider.IsPKCE())
	assert.NotNil(t, provider.HttpClient())

	options := []oauth.ProviderOpts{
		oauth.WithLinkingAllowed(), oauth.WithCreationAllowed(), oauth.WithAutoCreation(), oauth.WithAutoUpdate(),
	}
	provider, err = New("clientID", "clientSecret", "redirectURI", nil, http.DefaultClient, options...)
	require.NoError(t, err)
	assert.True(t, provider.IsLinkingAllowed())
	assert.True(t, provider.IsCreationAllowed())
	assert.True(t, provider.IsAutoCreation())
	assert.True(t, provider.IsAutoUpdate())
	assert.True(t, provider.IsPKCE())
}

func TestDefaultScopes_ReturnsCopy(t *testing.T) {
	scopes := DefaultScopes()
	scopes[0] = "changed"
	assert.Equal(t, []string{"login:email", "login:info"}, DefaultScopes())
}

func TestProvider_CallbackSession_State(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	tests := []struct {
		name    string
		query   url.Values
		wantErr bool
	}{
		{name: "intent state", query: url.Values{"state": {"297346512345678901"}}},
		{name: "auth request state", query: url.Values{"state": {"V2_297346512345678901"}}},
		{name: "no state", query: nil},
		{name: "forged long state", query: url.Values{"state": {"297346512345678901-" + nonce}}, wantErr: true},
		{name: "forged long state as second value", query: url.Values{"state": {"297346512345678901", "297346512345678901-" + nonce}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, err := New("clientID", "clientSecret", "redirectURI", nil, http.DefaultClient)
			require.NoError(t, err)

			session, err := provider.CallbackSession("code", tt.query, map[string]any{oauth.CodeVerifier: "verifier"})
			if tt.wantErr {
				assert.True(t, zerrors.IsErrorInvalidArgument(err))
				assert.ErrorContains(t, err, "ID=EXTIDP-state")
				assert.Nil(t, session)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]any{oauth.CodeVerifier: "verifier"}, session.PersistentParameters())
			assert.True(t, session.ExpiresAt().IsZero())

			tokenSession, ok := session.(idp.TokenSession)
			require.True(t, ok)
			assert.Nil(t, tokenSession.Tokens())
		})
	}
}
