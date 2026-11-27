package login

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"

	http_utils "github.com/zitadel/zitadel/internal/api/http"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/idp/providers/saml"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/zerrors"
)

var extLongStateRegexp = regexp.MustCompile(`^` + extAuthReqID + `-[0-9a-f]{32}$`)

func TestExtProvider(t *testing.T) {
	l := &Login{
		idpConfigAlg: crypto.CreateMockEncryptionAlg(gomock.NewController(t)),
		httpClient:   http.DefaultClient,
	}
	ctx := http_utils.WithDomainContext(context.Background(), &http_utils.DomainCtx{InstanceHost: "auth.example.com", Protocol: "https"})
	const redirectURI = "https://auth.example.com" + HandlerPrefix + EndpointExternalLoginCallback

	authURL := func(t *testing.T, provider idp.Provider) *url.URL {
		session, err := provider.BeginAuth(ctx, extAuthReqID)
		require.NoError(t, err)
		auth, err := session.GetAuth(ctx)
		require.NoError(t, err)
		redirect, ok := auth.(*idp.RedirectAuth)
		require.True(t, ok)
		parsed, err := url.Parse(redirect.RedirectURL)
		require.NoError(t, err)
		return parsed
	}

	t.Run("Yandex with default scopes", func(t *testing.T) {
		provider, err := l.extProvider(ctx, &query.IDPTemplate{
			Type:              domain.IDPTypeYandex,
			YandexIDPTemplate: &query.YandexIDPTemplate{ClientID: "yandex-client", ClientSecret: extCryptoValue(extSecretClient)},
		})
		require.NoError(t, err)
		require.IsType(t, new(yandex.Provider), provider)
		config := provider.(*yandex.Provider).OAuthConfig()
		assert.Equal(t, extSecretClient, config.ClientSecret, "the secret must be decrypted")

		got := authURL(t, provider)
		assert.Equal(t, "oauth.yandex.com", got.Host)
		assert.Equal(t, "yandex-client", got.Query().Get("client_id"))
		assert.Equal(t, redirectURI, got.Query().Get("redirect_uri"))
		assert.Equal(t, strings.Join(yandex.DefaultScopes(), " "), got.Query().Get("scope"))
		assert.Equal(t, extAuthReqID, got.Query().Get("state"))
		assert.Equal(t, "S256", got.Query().Get("code_challenge_method"))
	})

	t.Run("VK ID with and without service token", func(t *testing.T) {
		for name, serviceToken := range map[string]*crypto.CryptoValue{
			"confidential": extCryptoValue(extSecretServiceToken),
			"public":       nil,
		} {
			t.Run(name, func(t *testing.T) {
				provider, err := l.extProvider(ctx, &query.IDPTemplate{
					Type:            domain.IDPTypeVKID,
					VKIDIDPTemplate: &query.VKIDIDPTemplate{ClientID: "vk-client", ServiceToken: serviceToken, Scopes: []string{"email", "phone"}},
				})
				require.NoError(t, err)
				require.IsType(t, new(vkid.Provider), provider)

				got := authURL(t, provider)
				assert.Equal(t, "id.vk.ru", got.Host)
				assert.Equal(t, "vk-client", got.Query().Get("client_id"))
				assert.Equal(t, redirectURI, got.Query().Get("redirect_uri"))
				assert.Equal(t, "email phone", got.Query().Get("scope"))
				assert.Regexp(t, extLongStateRegexp, got.Query().Get("state"))
				assertNoExtSecrets(t, "authorization URL", got.String())
			})
		}
	})

	foreignKey := &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "other", Crypted: []byte("x")}
	for name, template := range map[string]*query.IDPTemplate{
		"Yandex without settings": {Type: domain.IDPTypeYandex},
		"Yandex without secret":   {Type: domain.IDPTypeYandex, YandexIDPTemplate: &query.YandexIDPTemplate{ClientID: "c"}},
		"Yandex secret not decryptable": {Type: domain.IDPTypeYandex,
			YandexIDPTemplate: &query.YandexIDPTemplate{ClientID: "c", ClientSecret: foreignKey}},
		"VK ID without settings": {Type: domain.IDPTypeVKID},
		"VK ID token not decryptable": {Type: domain.IDPTypeVKID,
			VKIDIDPTemplate: &query.VKIDIDPTemplate{ClientID: "c", ServiceToken: foreignKey}},
		"VK ID without client ID": {Type: domain.IDPTypeVKID, VKIDIDPTemplate: &query.VKIDIDPTemplate{}},
		"not a fork type":         {Type: domain.IDPTypeGitHub},
	} {
		t.Run(name, func(t *testing.T) {
			provider, err := l.extProvider(ctx, template)
			require.Error(t, err)
			// a typed nil pointer would not compare equal to nil
			assert.True(t, provider == nil, "provider must be a nil interface")
		})
	}
}

// TestExtSignInVKID runs the whole flow: selection of the provider, redirect and callback.
func TestExtSignInVKID(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeVKID)
	_, authURL := env.start(extAuthReqID)

	state := authURL.Query().Get("state")
	assert.Regexp(t, extLongStateRegexp, state)
	stored := env.repo.requests[extAuthReqID].SelectedIDPConfigArgs
	verifier, ok := stored[oauth.CodeVerifier].(string)
	require.True(t, ok)
	assert.Equal(t, oauth2.S256ChallengeFromVerifier(verifier), authURL.Query().Get("code_challenge"))
	assert.True(t, longstate.Verify(state, stored[vkid.StateHashParam]))
	arguments := maps.Clone(stored)

	env.resetRecords()
	response := env.callback(extAgent, extValidCallback(state))

	env.assertSignedIn(response, "vk-user-1")
	assert.False(t, env.repo.externalUser.IsEmailVerified, "VK ID emails must stay unverified")
	assert.Equal(t, arguments, env.repo.requests[extAuthReqID].SelectedIDPConfigArgs, "the arguments must not be changed")

	require.Len(t, env.idps.requests, 2)
	token := env.idps.requests[0]
	assert.Equal(t, "id.vk.ru/oauth2/auth", token.url)
	assert.Empty(t, token.authorization)
	assert.Equal(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {extSecretCode},
		"code_verifier": {verifier},
		"redirect_uri":  {"https://auth.example.com" + HandlerPrefix + EndpointExternalLoginCallback},
		"client_id":     {"vk-client"},
		"device_id":     {extDeviceID},
		"state":         {state},
		"service_token": {extSecretServiceToken},
	}, token.form)
	assertNoExtSecrets(t, "response", response.Body.String(), verifier)
}

func TestExtSignInYandex(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeYandex)
	_, authURL := env.start(extAuthReqID)

	assert.Equal(t, extAuthReqID, authURL.Query().Get("state"))
	stored := env.repo.requests[extAuthReqID].SelectedIDPConfigArgs
	verifier, ok := stored[oauth.CodeVerifier].(string)
	require.True(t, ok)
	assert.NotContains(t, stored, vkid.StateHashParam)
	arguments := maps.Clone(stored)

	env.resetRecords()
	response := env.callback(extAgent, url.Values{"state": {extAuthReqID}, "code": {extSecretCode}}.Encode())

	env.assertSignedIn(response, "yandex-user-1")
	assert.True(t, env.repo.externalUser.IsEmailVerified)
	assert.Equal(t, arguments, env.repo.requests[extAuthReqID].SelectedIDPConfigArgs, "the arguments must not be changed")

	require.Len(t, env.idps.requests, 2)
	assert.Equal(t, "oauth.yandex.com/token", env.idps.requests[0].url)
	assert.Equal(t, extSecretCode, env.idps.requests[0].form.Get("code"))
	assert.Equal(t, verifier, env.idps.requests[0].form.Get("code_verifier"))
	assert.Equal(t, "Bearer "+extSecretAccessToken, env.idps.requests[1].authorization)
	assertNoExtSecrets(t, "response", response.Body.String(), verifier)
}

// TestExtExistingProviderUnchanged runs the same flow with a provider type which existed before.
func TestExtExistingProviderUnchanged(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeOAuth)
	_, authURL := env.start(extAuthReqID)
	assert.Equal(t, extAuthReqID, authURL.Query().Get("state"))

	env.resetRecords()
	// additional query parameters like device_id are ignored as before
	response := env.callback(extAgent, extValidCallback(extAuthReqID))
	env.assertSignedIn(response, "oauth-user-1")
	require.Len(t, env.idps.requests, 2)
	assert.NotContains(t, env.idps.requests[0].form, "device_id")

	// a failed code exchange still runs the failure handling of the auth request
	env.resetRecords()
	env.idps.failToken = true
	env.repo.externalUser = nil
	response = env.callback(extAgent, extValidCallback(extAuthReqID))
	assert.Nil(t, env.repo.externalUser)
	assert.True(t, env.db.ran(extSQLActions))
	assert.Contains(t, response.Body.String(), extAuthReqID)

	// a long state never addresses an auth request of an existing provider
	env.resetRecords()
	state, _, err := longstate.New(extAuthReqID)
	require.NoError(t, err)
	response = env.callback(extAgent, extValidCallback(state))
	assert.Empty(t, env.idps.requests)
	assert.NotContains(t, response.Body.String(), extAuthReqID)
	assert.Contains(t, response.Body.String(), "Could not find authrequest")
}

// extAssertUntouched asserts that a callback was rejected after (only) looking up the auth request:
// nothing was changed, nothing of the auth request was used and no request was sent to the identity provider.
func extAssertUntouched(t *testing.T, env *extEnv, before map[string]domain.AuthRequest, response *httptest.ResponseRecorder, lookedUp string) {
	t.Helper()
	assert.Equal(t, []string{"AuthRequestByID(" + lookedUp + "," + extAgent + ")"}, env.repo.calls)
	assert.Equal(t, before, env.repo.snapshot())
	assert.Empty(t, env.idps.requests, "no request must be sent to the identity provider")
	assert.False(t, env.db.ran(extSQLActions), "no action must run for the auth request")
	assert.Equal(t, http.StatusOK, response.Code)
	assert.Empty(t, response.Header().Get("Location"))
	body := response.Body.String()
	assert.NotContains(t, body, extAuthReqID)
	assert.NotContains(t, body, extOtherAuthReqID)
	assert.NotContains(t, body, extVictimLoginName)
	assert.Regexp(t, `Could not find authrequest|Errors\.Intent\.ResponseInvalid`, body)
}

// extMarkAsVictim adds a known user to the auth request. Using it in the failure handling
// would run actions, request the local authentication and render the user.
func extMarkAsVictim(env *extEnv) {
	for _, request := range env.repo.requests {
		request.UserID = "user-1"
		request.UserOrgID = extOrgID
		request.LoginName = extVictimLoginName
		request.UserName = extVictimLoginName
	}
}

// TestExtCallbackDetectsUse proves that [extAssertUntouched] would notice a used auth request:
// a genuine error response of VK ID runs the failure handling of the auth request.
func TestExtCallbackDetectsUse(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeVKID)
	_, authURL := env.start(extAuthReqID)
	extMarkAsVictim(env)
	env.resetRecords()

	response := env.callback(extAgent, url.Values{
		"state": {authURL.Query().Get("state")}, "error": {"access_denied"},
	}.Encode())

	assert.True(t, env.db.ran(extSQLActions))
	assert.Contains(t, response.Body.String(), extAuthReqID)
	assert.Empty(t, env.idps.requests)
}

func TestExtCallbackRejected(t *testing.T) {
	// genuine is the long state sent to VK ID for extAuthReqID, other the one of a second auth request.
	type states struct{ genuine, other string }

	nonceOf := func(state string) string { return state[strings.LastIndex(state, "-")+1:] }
	flipLast := func(state string) string {
		replacement := "0"
		if strings.HasSuffix(state, "0") {
			replacement = "1"
		}
		return state[:len(state)-1] + replacement
	}
	withState := func(state string) string { return extValidCallback(state) }
	without := func(state, key string) string {
		values, _ := url.ParseQuery(extValidCallback(state))
		values.Del(key)
		return values.Encode()
	}
	with := func(state, key string, value ...string) string {
		values, _ := url.ParseQuery(extValidCallback(state))
		values[key] = value
		return values.Encode()
	}

	tests := []struct {
		name string
		// prepare changes the environment after both auth requests selected VK ID
		prepare  func(t *testing.T, env *extEnv, s states)
		query    func(s states) string
		lookedUp string
		// stillValid expects the genuine callback to succeed after the rejection
		stillValid bool
	}{
		// tampered
		{name: "tampered nonce", query: func(s states) string { return withState(flipLast(s.genuine)) }, lookedUp: extAuthReqID, stillValid: true},
		{name: "nonce of another auth request", query: func(s states) string { return withState(extAuthReqID + "-" + nonceOf(s.other)) }, lookedUp: extAuthReqID, stillValid: true},
		{name: "ID of another auth request", query: func(s states) string { return withState(extOtherAuthReqID + "-" + nonceOf(s.genuine)) }, lookedUp: extOtherAuthReqID, stillValid: true},
		{name: "uppercase nonce", query: func(s states) string { return withState(extAuthReqID + "-" + strings.ToUpper(nonceOf(s.genuine))) }, lookedUp: extAuthReqID + "-" + "?", stillValid: true},
		{name: "extended", query: func(s states) string { return withState(s.genuine + "0") }, lookedUp: extAuthReqID + "-" + "?", stillValid: true},
		{name: "tampered with error response", query: func(s states) string {
			return url.Values{"state": {flipLast(s.genuine)}, "error": {"access_denied"}}.Encode()
		}, lookedUp: extAuthReqID, stillValid: true},
		{name: "two states, tampered one last", query: func(s states) string { return with(s.genuine, "state", s.genuine, flipLast(s.genuine)) }, lookedUp: extAuthReqID, stillValid: true},
		{name: "two states, tampered one first", query: func(s states) string { return with(s.genuine, "state", flipLast(s.genuine), s.genuine) }, lookedUp: extAuthReqID, stillValid: true},
		// truncated
		{name: "truncated by one character", query: func(s states) string { return withState(s.genuine[:len(s.genuine)-1]) }, lookedUp: extAuthReqID + "-" + "?", stillValid: true},
		{name: "truncated to the ID", query: func(s states) string { return withState(extAuthReqID) }, lookedUp: extAuthReqID, stillValid: true},
		{name: "truncated to the ID with separator", query: func(s states) string { return withState(extAuthReqID + "-") }, lookedUp: extAuthReqID + "-", stillValid: true},
		{name: "truncated to the ID with error response", query: func(s states) string {
			return url.Values{"state": {extAuthReqID}, "error": {"access_denied"}}.Encode()
		}, lookedUp: extAuthReqID, stillValid: true},
		{name: "plain ID as RelayState", query: func(s states) string {
			return url.Values{"RelayState": {extAuthReqID}, "code": {extSecretCode}, "device_id": {extDeviceID}}.Encode()
		}, lookedUp: extAuthReqID, stillValid: true},
		{name: "empty state", query: func(s states) string { return withState("") }, lookedUp: "", stillValid: true},
		// wrong provider
		{name: "long state for an auth request which selected Yandex",
			prepare: func(t *testing.T, env *extEnv, _ states) {
				env.useIDP(domain.IDPTypeYandex)
				env.start(extAuthReqID)
			},
			query: func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
		{name: "long state for an auth request which selected generic OAuth",
			prepare: func(t *testing.T, env *extEnv, _ states) {
				env.useIDP(domain.IDPTypeOAuth)
				env.start(extAuthReqID)
			},
			query: func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
		{name: "long state while the selected provider is GitHub",
			prepare: func(t *testing.T, env *extEnv, _ states) { env.useIDP(domain.IDPTypeGitHub) },
			query:   func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
		{name: "long state while the selected provider is Yandex",
			prepare: func(t *testing.T, env *extEnv, _ states) { env.useIDP(domain.IDPTypeYandex) },
			query:   func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
		{name: "plain state with a long one in front for Yandex",
			prepare: func(t *testing.T, env *extEnv, _ states) {
				env.useIDP(domain.IDPTypeYandex)
				env.start(extAuthReqID)
			},
			query:    func(s states) string { return with(extAuthReqID, "state", s.genuine, extAuthReqID) },
			lookedUp: extAuthReqID},
		// callback parameters
		{name: "missing device_id", query: func(s states) string { return without(s.genuine, "device_id") }, lookedUp: extAuthReqID, stillValid: true},
		{name: "empty device_id", query: func(s states) string { return with(s.genuine, "device_id", "") }, lookedUp: extAuthReqID, stillValid: true},
		{name: "too long device_id", query: func(s states) string { return with(s.genuine, "device_id", strings.Repeat("d", 201)) }, lookedUp: extAuthReqID, stillValid: true},
		{name: "missing code", query: func(s states) string { return without(s.genuine, "code") }, lookedUp: extAuthReqID, stillValid: true},
		{name: "missing code verifier",
			prepare: func(t *testing.T, env *extEnv, _ states) {
				request := env.repo.requests[extAuthReqID]
				request.SelectedIDPConfigArgs = map[string]any{vkid.StateHashParam: request.SelectedIDPConfigArgs[vkid.StateHashParam]}
			},
			query: func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
		{name: "stored state hash is not a string",
			prepare: func(t *testing.T, env *extEnv, _ states) {
				env.repo.requests[extAuthReqID].SelectedIDPConfigArgs[vkid.StateHashParam] = true
			},
			query: func(s states) string { return withState(s.genuine) }, lookedUp: extAuthReqID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newExtEnv(t, domain.IDPTypeVKID)
			_, first := env.start(extAuthReqID)
			_, second := env.start(extOtherAuthReqID)
			s := states{genuine: first.Query().Get("state"), other: second.Query().Get("state")}
			extMarkAsVictim(env)
			if tt.prepare != nil {
				tt.prepare(t, env, s)
			}
			before := env.repo.snapshot()
			env.resetRecords()

			query := tt.query(s)
			response := env.callback(extAgent, query)

			// "?" stands for a state which is not split and is therefore looked up as a whole
			lookedUp := tt.lookedUp
			if strings.HasSuffix(lookedUp, "?") {
				values, err := url.ParseQuery(query)
				require.NoError(t, err)
				lookedUp = values.Get("state")
			}
			extAssertUntouched(t, env, before, response, lookedUp)

			if tt.stillValid {
				env.resetRecords()
				env.assertSignedIn(env.callback(extAgent, extValidCallback(s.genuine)), "vk-user-1")
			}
		})
	}
}

// TestExtCallbackSelectionChanged makes sure a state of VK ID is useless after another provider was selected.
func TestExtCallbackSelectionChanged(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeVKID)
	_, first := env.start(extAuthReqID)
	_, second := env.start(extAuthReqID)
	assert.NotEqual(t, first.Query().Get("state"), second.Query().Get("state"))
	before := env.repo.snapshot()
	env.resetRecords()

	response := env.callback(extAgent, extValidCallback(first.Query().Get("state")))

	extAssertUntouched(t, env, before, response, extAuthReqID)
}

// TestExtCallbackUserAgentBinding makes sure the binding of the auth request to the browser still applies.
func TestExtCallbackUserAgentBinding(t *testing.T) {
	for _, idpType := range []domain.IDPType{domain.IDPTypeVKID, domain.IDPTypeYandex} {
		t.Run(idpType.DisplayName(), func(t *testing.T) {
			env := newExtEnv(t, idpType)
			_, authURL := env.start(extAuthReqID)
			state := authURL.Query().Get("state")
			before := env.repo.snapshot()
			env.resetRecords()

			response := env.callback(extForeignAgent, extValidCallback(state))

			assert.Equal(t, []string{"AuthRequestByID(" + extAuthReqID + "," + extForeignAgent + ")"}, env.repo.calls)
			assert.Equal(t, before, env.repo.snapshot())
			assert.Empty(t, env.idps.requests)
			assert.False(t, env.db.ran(extSQLActions))
			assert.NotContains(t, response.Body.String(), extAuthReqID)
			assert.Contains(t, response.Body.String(), "User Agent does not correspond")
		})
	}
}

// TestExtVKIDEmailNeverAutoLinks makes sure the unverified email of VK ID never links an existing user.
func TestExtVKIDEmailNeverAutoLinks(t *testing.T) {
	user := &vkid.User{UserID: "vk-user-1", Email: extVictimLoginName, Verified: []byte("true")}
	externalUser := mapIDPUserToExternalUser(user, extIDPID, false)
	require.False(t, externalUser.IsEmailVerified)

	// neither queries nor repository are set: searching or linking a user would panic
	l := new(Login)
	linked, err := l.checkAutoLinking(
		httptest.NewRequest(http.MethodGet, "/", nil),
		&domain.AuthRequest{ID: extAuthReqID},
		&query.IDPTemplate{Type: domain.IDPTypeVKID, AutoLinking: domain.AutoLinkingOptionEmail},
		externalUser,
		&domain.Human{},
	)
	require.NoError(t, err)
	assert.False(t, linked)
}

// TestExtTokens makes sure the tokens are passed to the post authentication actions.
func TestExtTokens(t *testing.T) {
	for _, idpType := range []domain.IDPType{domain.IDPTypeVKID, domain.IDPTypeYandex} {
		t.Run(idpType.DisplayName(), func(t *testing.T) {
			env := newExtEnv(t, idpType)
			_, authURL := env.start(extAuthReqID)
			identityProvider, err := env.login.query.IDPTemplateByID(extContext(), false, extIDPID, false, nil)
			require.NoError(t, err)
			provider, err := env.login.extProvider(context.Background(), identityProvider)
			require.NoError(t, err)
			values, err := url.ParseQuery(extValidCallback(authURL.Query().Get("state")))
			require.NoError(t, err)

			session, err := extCallbackSession(provider, extSecretCode, values, env.repo.requests[extAuthReqID].SelectedIDPConfigArgs)
			require.NoError(t, err)
			assert.Nil(t, tokens(session))
			_, err = session.FetchUser(context.Background())
			require.NoError(t, err)

			got := tokens(session)
			require.NotNil(t, got)
			assert.Equal(t, extSecretAccessToken, got.AccessToken)
			assert.Equal(t, extSecretRefreshToken, got.RefreshToken)
		})
	}
	t.Run("sessions without tokens", func(t *testing.T) {
		assert.Nil(t, tokens(nil))
		assert.Nil(t, tokens(new(saml.Session)))
		assert.Nil(t, tokens(new(oauth.Session)))
	})
}

// TestExtCallbackSessionUnsupported makes sure only providers implementing the hook are accepted.
func TestExtCallbackSessionUnsupported(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeOAuth)
	identityProvider, err := env.login.query.IDPTemplateByID(extContext(), false, extIDPID, false, nil)
	require.NoError(t, err)
	provider, err := env.login.oauthProvider(context.Background(), identityProvider)
	require.NoError(t, err)

	session, err := extCallbackSession(provider, extSecretCode, url.Values{}, nil)
	assert.Nil(t, session)
	assert.True(t, zerrors.IsUnimplemented(err), err)
}

// TestExtNoSecretsInResponsesOrLogs runs successful and failing sign-ins with identity providers
// repeating all secrets in their error responses.
func TestExtNoSecretsInResponsesOrLogs(t *testing.T) {
	for _, idpType := range []domain.IDPType{domain.IDPTypeVKID, domain.IDPTypeYandex} {
		for name, tt := range map[string]struct {
			failToken, failUserInfo bool
			// query changes the otherwise valid callback
			query    func(state string) string
			wantLogs string
		}{
			"success":        {},
			"token error":    {failToken: true, wantLogs: "unsuccessful response, status 400, error invalid_grant"},
			"userinfo error": {failUserInfo: true, wantLogs: "external authentication failed"},
			"tampered state": {query: func(state string) string { return extValidCallback(state + "0") }},
			"missing code": {query: func(state string) string {
				return url.Values{"state": {state}, "device_id": {extDeviceID}}.Encode()
			}},
			"error response": {query: func(state string) string {
				return url.Values{"state": {state}, "error": {"access_denied"}}.Encode()
			}},
		} {
			t.Run(idpType.DisplayName()+" "+name, func(t *testing.T) {
				env := newExtEnv(t, idpType)
				logs := captureExtLogs(t)

				startResponse, authURL := env.start(extAuthReqID)
				verifier, ok := env.repo.requests[extAuthReqID].SelectedIDPConfigArgs[oauth.CodeVerifier].(string)
				require.True(t, ok)
				env.idps.failToken, env.idps.failUserInfo = tt.failToken, tt.failUserInfo
				callback := extValidCallback(authURL.Query().Get("state"))
				if tt.query != nil {
					callback = tt.query(authURL.Query().Get("state"))
				}

				response := env.callback(extAgent, callback)

				for where, got := range map[string]*httptest.ResponseRecorder{"start": startResponse, "callback": response} {
					headers := new(strings.Builder)
					require.NoError(t, got.Header().Write(headers))
					assertNoExtSecrets(t, where+" headers", headers.String(), verifier)
					assertNoExtSecrets(t, where+" body", got.Body.String(), verifier)
				}
				assertNoExtSecrets(t, "logs", logs.String(), verifier)
				// proves the logs were captured
				assert.Contains(t, logs.String(), tt.wantLogs)
				if tt.failToken || tt.failUserInfo {
					assert.NotEmpty(t, logs.String())
					assert.Contains(t, logs.String(), "external authentication failed")
				}
			})
		}
	}
}

// TestExtErrorDetailsWithoutSecrets covers the error page of the fallback to the local authentication,
// which shows the details of the error.
func TestExtErrorDetailsWithoutSecrets(t *testing.T) {
	for _, idpType := range []domain.IDPType{domain.IDPTypeVKID, domain.IDPTypeYandex} {
		t.Run(idpType.DisplayName(), func(t *testing.T) {
			env := newExtEnv(t, idpType)
			logs := captureExtLogs(t)
			_, authURL := env.start(extAuthReqID)
			args := env.repo.requests[extAuthReqID].SelectedIDPConfigArgs
			ctx := extContext()
			identityProvider, err := env.login.query.IDPTemplateByID(ctx, false, extIDPID, false, nil)
			require.NoError(t, err)
			provider, err := env.login.extProvider(ctx, identityProvider)
			require.NoError(t, err)
			values, err := url.ParseQuery(extValidCallback(authURL.Query().Get("state")))
			require.NoError(t, err)
			session, err := extCallbackSession(provider, extSecretCode, values, args)
			require.NoError(t, err)
			env.idps.failToken = true
			_, fetchErr := session.FetchUser(ctx)
			require.Error(t, fetchErr)

			_, message, popup := env.login.getErrorMessage(extRequest("/"), WrapIdPError(fetchErr))

			assert.True(t, popup)
			assert.Contains(t, message, "status 400")
			verifier, _ := args[oauth.CodeVerifier].(string)
			assertNoExtSecrets(t, "error message", message, verifier)
			assertNoExtSecrets(t, "error", fetchErr.Error(), verifier)
			assertNoExtSecrets(t, "logs", logs.String(), verifier)
		})
	}
}

// TestExtTemplateButtons renders the login and the register option page with the fork providers.
func TestExtTemplateButtons(t *testing.T) {
	env := newExtEnv(t, domain.IDPTypeVKID)
	authReq := extNewAuthRequest(extAuthReqID)
	authReq.LoginPolicy.AllowRegister = true
	authReq.AllowedExternalIDPs = []*domain.IDPProvider{
		{IDPConfigID: "yandex-default", IDPType: domain.IDPTypeYandex},
		{IDPConfigID: "vkid-named", IDPType: domain.IDPTypeVKID, Name: "Company VK"},
		{IDPConfigID: "vkid-default", IDPType: domain.IDPTypeVKID},
		{IDPConfigID: "google-1", IDPType: domain.IDPTypeGoogle},
	}

	for name, page := range map[string]struct {
		render func(w http.ResponseWriter, r *http.Request)
		url    string
	}{
		"login": {
			render: func(w http.ResponseWriter, r *http.Request) { env.login.renderLogin(w, r, authReq, nil) },
			url:    HandlerPrefix + EndpointExternalLogin,
		},
		"register option": {
			render: func(w http.ResponseWriter, r *http.Request) { env.login.renderRegisterOption(w, r, authReq, nil) },
			url:    HandlerPrefix + EndpointExternalRegister,
		},
	} {
		t.Run(name, func(t *testing.T) {
			body := env.serve(page.render, extAgent, HandlerPrefix+EndpointLogin).Body.String()

			for idpConfigID, button := range map[string]struct{ class, label string }{
				"yandex-default": {class: "yandex", label: "Yandex"},
				"vkid-named":     {class: "vkid", label: "Company VK"},
				"vkid-default":   {class: "vkid", label: "VK ID"},
				"google-1":       {class: "google", label: "Google"},
			} {
				// a button without any image: an empty logo box and the name of the provider
				assert.Regexp(t,
					`<a href="`+regexp.QuoteMeta(page.url)+`\?authRequestID=`+extAuthReqID+`&(amp;)?idpConfigID=`+idpConfigID+`"\s+`+
						`class="lgn-idp `+button.class+`">\s*<span class="logo"></span>\s*`+
						`<span class="provider-name">`+button.label+`</span>\s*</a>`,
					body,
				)
			}
		})
	}
}
