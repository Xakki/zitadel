package vkid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const testIntentID = "297346512345678901"

func newTestProvider(t *testing.T, serviceToken string, client *http.Client, opts ...Option) *Provider {
	t.Helper()
	provider, err := New("clientID", serviceToken, testRedirectURI, []string{"email", "phone"}, client, opts...)
	require.NoError(t, err)
	return provider
}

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

// T-VK-1
func TestProvider_BeginAuth(t *testing.T) {
	provider := newTestProvider(t, testServiceToken, http.DefaultClient)

	session, err := provider.BeginAuth(context.Background(), testIntentID,
		idp.LoginHintParam("user@example.com"), idp.UserAgentID("agent"))
	require.NoError(t, err)

	parameters := session.PersistentParameters()
	require.Len(t, parameters, 2)
	verifier, ok := parameters["codeVerifier"].(string)
	require.True(t, ok)
	assert.Regexp(t, `^[a-zA-Z0-9_-]{43,128}$`, verifier)

	authURL := authURLOf(t, session)
	assert.Equal(t, "https://id.vk.ru/authorize", authURL.Scheme+"://"+authURL.Host+authURL.Path)

	state := authURL.Query().Get("state")
	assert.Regexp(t, `^[a-zA-Z0-9_-]{32,}$`, state)
	id, long := longstate.Split(state)
	assert.True(t, long)
	assert.Equal(t, testIntentID, id)

	sum := sha256.Sum256([]byte(state))
	assert.Equal(t, hex.EncodeToString(sum[:]), parameters["vkidStateHash"], "only the hash of the state is stored")
	for _, value := range parameters {
		assert.NotEqual(t, state, value)
	}

	// no prompt, no login_hint, no secret
	assert.Equal(t, url.Values{
		"client_id":             {"clientID"},
		"redirect_uri":          {testRedirectURI},
		"response_type":         {"code"},
		"scope":                 {"email phone"},
		"state":                 {state},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
	}, authURL.Query())
	assert.NotContains(t, authURL.String(), testServiceToken)
	assert.NotContains(t, authURL.String(), verifier)

	second, err := provider.BeginAuth(context.Background(), testIntentID)
	require.NoError(t, err)
	assert.NotEqual(t, state, authURLOf(t, second).Query().Get("state"))
	assert.NotEqual(t, verifier, second.PersistentParameters()["codeVerifier"])
}

func TestProvider_BeginAuth_WithoutScopes(t *testing.T) {
	provider, err := New("clientID", "", testRedirectURI, nil, http.DefaultClient)
	require.NoError(t, err)

	session, err := provider.BeginAuth(context.Background(), testIntentID)
	require.NoError(t, err)
	assert.NotContains(t, authURLOf(t, session).Query(), "scope")
}

func TestProvider_BeginAuth_InvalidID(t *testing.T) {
	provider := newTestProvider(t, "", http.DefaultClient)

	session, err := provider.BeginAuth(context.Background(), "invalid-id")
	assert.True(t, zerrors.IsErrorInvalidArgument(err))
	assert.Nil(t, session)
}

func TestNew(t *testing.T) {
	_, err := New("", "", testRedirectURI, nil, http.DefaultClient)
	assert.True(t, zerrors.IsErrorInvalidArgument(err))

	// the callback URL is empty if the provider is only used to read a stored user
	provider, err := New("clientID", "", "", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "VK ID", provider.Name())
	assert.NotNil(t, provider.httpClient)
	assert.False(t, provider.IsLinkingAllowed())
	assert.False(t, provider.IsCreationAllowed())
	assert.False(t, provider.IsAutoCreation())
	assert.False(t, provider.IsAutoUpdate())

	provider = newTestProvider(t, "", http.DefaultClient,
		WithLinkingAllowed(), WithCreationAllowed(), WithAutoCreation(), WithAutoUpdate())
	assert.True(t, provider.IsLinkingAllowed())
	assert.True(t, provider.IsCreationAllowed())
	assert.True(t, provider.IsAutoCreation())
	assert.True(t, provider.IsAutoUpdate())
}

// beginFlow returns the state sent to VK ID and the persistent parameters
// after a JSON round trip, as they are read from the event store.
func beginFlow(t *testing.T, provider *Provider) (state string, arguments map[string]any) {
	t.Helper()
	session, err := provider.BeginAuth(context.Background(), testIntentID)
	require.NoError(t, err)

	stored, err := json.Marshal(session.PersistentParameters())
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(stored, &arguments))
	return authURLOf(t, session).Query().Get("state"), arguments
}

// T-VK-4
func TestProvider_CallbackSession(t *testing.T) {
	type callback struct {
		code      string
		query     url.Values
		arguments map[string]any
	}
	tests := []struct {
		name   string
		modify func(c *callback, otherState string, otherArguments map[string]any)
		wantID string
	}{
		{
			name: "valid callback",
		},
		{
			name: "device id with maximal length",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Set("device_id", strings.Repeat("d", 200))
			},
		},
		{
			name: "missing state",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Del("state")
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "plain intent id as state",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Set("state", testIntentID)
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "forged nonce",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Set("state", testIntentID+"-"+strings.Repeat("0", 32))
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "state of another flow",
			modify: func(c *callback, otherState string, _ map[string]any) {
				c.query.Set("state", otherState)
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "stored hash of another flow",
			modify: func(c *callback, _ string, otherArguments map[string]any) {
				c.arguments = otherArguments
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "no stored arguments",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.arguments = nil
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "no stored state hash",
			modify: func(c *callback, _ string, _ map[string]any) {
				delete(c.arguments, "vkidStateHash")
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "stored state hash of wrong type",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.arguments["vkidStateHash"] = true
			},
			wantID: "EXTIDP-state",
		},
		{
			name: "missing device id",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Del("device_id")
			},
			wantID: "EXTIDP-Vd9sP5",
		},
		{
			name: "empty device id",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Set("device_id", "")
			},
			wantID: "EXTIDP-Vd9sP5",
		},
		{
			name: "too long device id",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.query.Set("device_id", strings.Repeat("d", 201))
			},
			wantID: "EXTIDP-Vd9sP5",
		},
		{
			name: "missing code",
			modify: func(c *callback, _ string, _ map[string]any) {
				c.code = ""
			},
			wantID: "EXTIDP-Vc8mT2",
		},
		{
			name: "missing code verifier",
			modify: func(c *callback, _ string, _ map[string]any) {
				delete(c.arguments, oauth.CodeVerifier)
			},
			wantID: "EXTIDP-Vv1xJ8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			fake := &fakeVK{token: validToken(""), userInfo: jsonResponse(http.StatusOK, fixture(t))}
			provider := newTestProvider(t, testServiceToken, fake.client(t))
			state, arguments := beginFlow(t, provider)
			otherState, otherArguments := beginFlow(t, provider)
			verifier := arguments[oauth.CodeVerifier].(string)

			c := &callback{
				code:      testCode,
				query:     url.Values{"code": {testCode}, "state": {state}, "device_id": {testDeviceID}},
				arguments: arguments,
			}
			if tt.modify != nil {
				tt.modify(c, otherState, otherArguments)
			}

			session, err := provider.CallbackSession(c.code, c.query, c.arguments)
			assert.Empty(t, fake.recorded(), "no request is sent while the callback is checked")
			if tt.wantID == "" {
				require.NoError(t, err)
				vkSession, ok := session.(*Session)
				require.True(t, ok)
				assert.Equal(t, testCode, vkSession.Code)
				assert.Equal(t, state, vkSession.State)
				assert.Equal(t, c.query.Get("device_id"), vkSession.DeviceID)
				assert.Equal(t, verifier, vkSession.CodeVerifier)
				return
			}
			require.Error(t, err)
			assert.Nil(t, session)
			assert.True(t, zerrors.IsErrorInvalidArgument(err))
			assert.ErrorContains(t, err, "ID="+tt.wantID+" ")
			flowSecrets := []string{testCode, testServiceToken, verifier}
			assertNoSecrets(t, err, flowSecrets)
			for _, secret := range flowSecrets {
				assert.NotContains(t, logs.String(), secret)
			}
		})
	}
}
