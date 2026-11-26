package vkid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const (
	testRedirectURI  = "https://zitadel.example.com/idps/callback"
	testServiceToken = "s3cr3t-service-token"
	testCode         = "s3cr3t-code"
	testCodeVerifier = "s3cr3t-code-verifier-0123456789-0123456789-abc"
	testAccessToken  = "s3cr3t-access-token"
	testRefreshToken = "s3cr3t-refresh-token"
	testIDToken      = "s3cr3t-id-token"
	testDeviceID     = "device-id_123"
)

var secrets = []string{testServiceToken, testCode, testCodeVerifier, testAccessToken, testRefreshToken, testIDToken}

// echo is a response body containing every secret, like a misbehaving upstream could send.
var echo = strings.Join(secrets, " ")

// validToken returns a token response. VK ID echoes the state, which is added if not empty.
func validToken(state string) response {
	body := map[string]any{
		"access_token":  testAccessToken,
		"refresh_token": testRefreshToken,
		"id_token":      testIDToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"user_id":       1234567890,
		"scope":         "email phone",
	}
	if state != "" {
		body["state"] = state
	}
	data, _ := json.Marshal(body)
	return jsonResponse(http.StatusOK, string(data))
}

func fixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/userinfo.json")
	require.NoError(t, err)
	return string(data)
}

// callbackSession runs the flow up to the callback with a known code verifier.
func callbackSession(t *testing.T, provider *Provider) (session *Session, state string) {
	t.Helper()
	state, arguments := beginFlow(t, provider)
	arguments[oauth.CodeVerifier] = testCodeVerifier
	callback, err := provider.CallbackSession(testCode, url.Values{"state": {state}, "device_id": {testDeviceID}}, arguments)
	require.NoError(t, err)
	session, ok := callback.(*Session)
	require.True(t, ok)
	return session, state
}

// T-VK-2
func TestSession_TokenRequest(t *testing.T) {
	tests := []struct {
		name         string
		serviceToken string
	}{
		{name: "public app"},
		{name: "confidential app", serviceToken: testServiceToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			fake := &fakeVK{userInfo: jsonResponse(http.StatusOK, fixture(t))}
			provider := newTestProvider(t, tt.serviceToken, fake.client(t))
			session, state := callbackSession(t, provider)
			fake.token = validToken(state)

			_, err := session.FetchUser(context.Background())
			require.NoError(t, err)

			requests := fake.recorded()
			require.Len(t, requests, 2)
			tokenRequest := requests[0]
			assert.Equal(t, http.MethodPost, tokenRequest.method)
			assert.Equal(t, "https://id.vk.ru/oauth2/auth", tokenRequest.originalURL)
			assert.Equal(t, "application/x-www-form-urlencoded", tokenRequest.header.Get("Content-Type"))
			assert.Empty(t, tokenRequest.header.Values("Authorization"))

			form, err := url.ParseQuery(tokenRequest.body)
			require.NoError(t, err)
			want := url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {testCode},
				"code_verifier": {testCodeVerifier},
				"redirect_uri":  {testRedirectURI},
				"client_id":     {"clientID"},
				"device_id":     {testDeviceID},
				"state":         {state},
			}
			if tt.serviceToken != "" {
				want.Set("service_token", tt.serviceToken)
			}
			assert.Equal(t, want, form)
			assert.NotContains(t, form, "client_secret")

			for _, secret := range secrets {
				assert.NotContains(t, logs.String(), secret)
			}
		})
	}
}

func TestSession_Tokens(t *testing.T) {
	fake := &fakeVK{userInfo: jsonResponse(http.StatusOK, fixture(t))}
	provider := newTestProvider(t, testServiceToken, fake.client(t))
	session, state := callbackSession(t, provider)
	fake.token = validToken(state)

	var tokenSession idp.TokenSession = session
	assert.Nil(t, tokenSession.Tokens())
	assert.True(t, session.ExpiresAt().IsZero())

	_, err := session.FetchUser(context.Background())
	require.NoError(t, err)

	require.NotNil(t, tokenSession.Tokens())
	assert.Equal(t, testAccessToken, tokenSession.Tokens().AccessToken)
	assert.Equal(t, testRefreshToken, tokenSession.Tokens().RefreshToken)
	assert.Equal(t, testIDToken, tokenSession.Tokens().IDToken)
	assert.Nil(t, tokenSession.Tokens().IDTokenClaims, "the id token is not validated")
	assert.WithinDuration(t, time.Now().Add(time.Hour), session.ExpiresAt(), time.Minute)

	// the code is single use, a second fetch reuses the tokens
	_, err = session.FetchUser(context.Background())
	require.NoError(t, err)
	assert.Len(t, fake.recorded(), 3)
}

// A response without state is accepted, the state was already verified in the callback.
func TestSession_TokenResponseWithoutState(t *testing.T) {
	fake := &fakeVK{token: validToken(""), userInfo: jsonResponse(http.StatusOK, fixture(t))}
	session, _ := callbackSession(t, newTestProvider(t, "", fake.client(t)))

	_, err := session.FetchUser(context.Background())
	assert.NoError(t, err)
}

func TestSession_TokenResponseStateMismatch(t *testing.T) {
	tests := []struct {
		name  string
		token response
	}{
		{name: "other state", token: validToken(testIntentID + "-" + strings.Repeat("0", 32))},
		{name: "state of wrong type", token: jsonResponse(http.StatusOK, `{"access_token":"`+testAccessToken+`","state":42}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVK{token: tt.token, userInfo: jsonResponse(http.StatusOK, fixture(t))}
			session, _ := callbackSession(t, newTestProvider(t, testServiceToken, fake.client(t)))

			user, err := session.FetchUser(context.Background())
			require.Error(t, err)
			assert.Nil(t, user)
			assert.True(t, zerrors.IsErrorInvalidArgument(err))
			assert.ErrorContains(t, err, "ID=EXTIDP-state ")
			assert.Nil(t, session.Tokens())
			assert.Len(t, fake.recorded(), 1, "the user info must not be requested")
			assertNoSecrets(t, err, secrets)
		})
	}
}

// T-VK-3
func TestSession_UserInfo(t *testing.T) {
	tests := []struct {
		name     string
		userInfo string
		wantID   string
	}{
		{name: "string user id", userInfo: `{"user":{"user_id":"1234567890"}}`, wantID: "1234567890"},
		{name: "numeric user id", userInfo: `{"user":{"user_id":1234567890}}`, wantID: "1234567890"},
		{name: "large numeric user id", userInfo: `{"user":{"user_id":92233720368547758079}}`, wantID: "92233720368547758079"},
		{name: "boolean verified as string", userInfo: `{"user":{"user_id":1,"verified":"false","sex":"2"}}`, wantID: "1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeVK{token: validToken(""), userInfo: jsonResponse(http.StatusOK, tt.userInfo)}
			provider := newTestProvider(t, testServiceToken, fake.client(t))
			session, _ := callbackSession(t, provider)

			user, err := session.FetchUser(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tt.wantID, user.GetID())

			requests := fake.recorded()
			require.Len(t, requests, 2)
			userRequest := requests[1]
			assert.Equal(t, http.MethodPost, userRequest.method)
			assert.Equal(t, "https://id.vk.ru/oauth2/user_info", userRequest.originalURL)
			assert.Equal(t, "application/x-www-form-urlencoded", userRequest.header.Get("Content-Type"))
			assert.Empty(t, userRequest.header.Values("Authorization"))
			form, err := url.ParseQuery(userRequest.body)
			require.NoError(t, err)
			assert.Equal(t, url.Values{
				"client_id":    {"clientID"},
				"access_token": {testAccessToken},
			}, form)

			// the user is stored as JSON with the intent and unmarshalled into InitUser
			data, err := json.Marshal(user)
			require.NoError(t, err)
			restored := provider.InitUser()
			require.NoError(t, json.Unmarshal(data, restored))
			assert.Equal(t, user, restored)
		})
	}
}

func TestSession_FetchUser_Mapping(t *testing.T) {
	fake := &fakeVK{token: validToken(""), userInfo: jsonResponse(http.StatusOK, fixture(t))}
	session, _ := callbackSession(t, newTestProvider(t, testServiceToken, fake.client(t)))

	user, err := session.FetchUser(context.Background())
	require.NoError(t, err)

	assert.Equal(t, "1234567890", user.GetID())
	assert.Equal(t, "Ivan", user.GetFirstName())
	assert.Equal(t, "Testov", user.GetLastName())
	assert.Equal(t, "Ivan Testov", user.GetDisplayName())
	assert.Empty(t, user.GetNickname())
	assert.Equal(t, "ivan@example.com", user.GetPreferredUsername())
	assert.Equal(t, domain.EmailAddress("ivan@example.com"), user.GetEmail())
	assert.False(t, user.IsEmailVerified())
	assert.Equal(t, domain.PhoneNumber("70000000000"), user.GetPhone())
	assert.False(t, user.IsPhoneVerified())
	assert.Equal(t, language.Und, user.GetPreferredLanguage())
	assert.Equal(t, "https://avatar.example.com/synthetic.jpg", user.GetAvatarURL())
	assert.Empty(t, user.GetProfile())
}

// T-VK-5
func TestUser_VerifiedIsNotEmailVerification(t *testing.T) {
	for _, verified := range []string{`true`, `"true"`, `1`} {
		t.Run(verified, func(t *testing.T) {
			user := new(User)
			require.NoError(t, json.Unmarshal([]byte(`{"user_id":1,"email":"user@example.com","verified":`+verified+`,"email_verified":true}`), user))

			assert.False(t, user.IsEmailVerified())
			// only the option of the identity provider makes the email verified
			assert.True(t, idp.AssumeEmailVerified(user).IsEmailVerified())
		})
	}
}

func TestUser_WithoutEmail(t *testing.T) {
	user := &User{UserID: "42", FirstName: "Ivan"}

	assert.Equal(t, "vk_42", user.GetPreferredUsername())
	assert.Equal(t, "Ivan", user.GetDisplayName())
	assert.Empty(t, user.GetEmail())
	assert.False(t, user.IsEmailVerified())
	assert.False(t, idp.AssumeEmailVerified(user).IsEmailVerified())
}

func TestSession_FetchUser_Errors(t *testing.T) {
	textResponse := func(status int, body string) response {
		return response{status: status, contentType: "text/html", body: body}
	}
	tests := []struct {
		name         string
		token        response
		userInfo     response
		wantID       string
		wantContains string
	}{
		{
			name:         "token error response",
			token:        jsonResponse(http.StatusBadRequest, `{"error":"invalid_grant","error_description":"`+echo+`"}`),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "vk id token request: unsuccessful response, status 400, error invalid_grant)",
		},
		{
			name:         "token error response with unknown error code",
			token:        jsonResponse(http.StatusBadRequest, `{"error":"`+testServiceToken+`","error_uri":"`+echo+`"}`),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "vk id token request: unsuccessful response, status 400)",
		},
		{
			name:         "token server error",
			token:        textResponse(http.StatusInternalServerError, echo),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "status 500)",
		},
		{
			name:         "token error with status ok",
			token:        jsonResponse(http.StatusOK, `{"error":"invalid_client","error_description":"`+echo+`"}`),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "status 200, error invalid_client)",
		},
		{
			name:         "token response not parsable",
			token:        jsonResponse(http.StatusOK, echo),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "vk id token request: invalid response",
		},
		{
			name:         "token response without access token",
			token:        jsonResponse(http.StatusOK, `{"id_token":"`+testIDToken+`"}`),
			wantID:       "EXTIDP-Vt3nQ6",
			wantContains: "vk id token request: invalid response",
		},
		{
			name:         "user info unauthorized",
			userInfo:     textResponse(http.StatusUnauthorized, echo),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "vk id user info request: unsuccessful response, status 401)",
		},
		{
			name:         "user info error response",
			userInfo:     jsonResponse(http.StatusBadRequest, `{"error":"invalid_request","error_description":"`+echo+`","state":"`+echo+`"}`),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "status 400, error invalid_request)",
		},
		{
			name:         "user info error with status ok",
			userInfo:     jsonResponse(http.StatusOK, `{"error":"slow_down","error_description":"`+echo+`","user":{"user_id":1}}`),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "status 200, error slow_down)",
		},
		{
			name:         "user info unknown error code",
			userInfo:     jsonResponse(http.StatusOK, `{"error":"`+testAccessToken+`"}`),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "unsuccessful response, status 200)",
		},
		{
			name:         "user info not parsable",
			userInfo:     jsonResponse(http.StatusOK, echo),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "vk id user info request: invalid response",
		},
		{
			name:         "user info with unexpected type",
			userInfo:     jsonResponse(http.StatusOK, `{"user":{"user_id":1,"first_name":1234567,"last_name":"`+testAccessToken+`"}}`),
			wantID:       "EXTIDP-Vu9kD1",
			wantContains: "invalid response",
		},
	}

	invalidUsers := map[string]string{
		"null":                  `null`,
		"no user":               `{}`,
		"null user":             `{"user":null}`,
		"top level user":        `{"user_id":"1"}`,
		"no user id":            `{"user":{"email":"user@example.com"}}`,
		"null user id":          `{"user":{"user_id":null}}`,
		"empty user id":         `{"user":{"user_id":""}}`,
		"blank user id":         `{"user":{"user_id":"  "}}`,
		"zero user id":          `{"user":{"user_id":0}}`,
		"zero string user id":   `{"user":{"user_id":"0"}}`,
		"negative user id":      `{"user":{"user_id":-1}}`,
		"fractional user id":    `{"user":{"user_id":1.5}}`,
		"exponential user id":   `{"user":{"user_id":1e9}}`,
		"boolean user id":       `{"user":{"user_id":true}}`,
		"object as user id":     `{"user":{"user_id":{"id":1}}}`,
		"array as user id":      `{"user":{"user_id":[1]}}`,
		"user is not an object": `{"user":"1"}`,
	}
	for name, body := range invalidUsers {
		tests = append(tests, struct {
			name         string
			token        response
			userInfo     response
			wantID       string
			wantContains string
		}{name: name, userInfo: jsonResponse(http.StatusOK, body), wantID: "EXTIDP-Vu9kD1"})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			fake := &fakeVK{token: tt.token, userInfo: tt.userInfo}
			if fake.token.status == 0 {
				fake.token = validToken("")
			}
			session, state := callbackSession(t, newTestProvider(t, testServiceToken, fake.client(t)))

			user, err := session.FetchUser(context.Background())
			require.Error(t, err)
			assert.Nil(t, user)
			assert.ErrorContains(t, err, "ID="+tt.wantID+" ")
			assert.ErrorContains(t, err, tt.wantContains)
			assertNoSecrets(t, err, append([]string{state}, secrets...))
			for _, secret := range secrets {
				assert.NotContains(t, logs.String(), secret)
			}
		})
	}
}

func TestSession_FetchUser_TransportErrors(t *testing.T) {
	failingClient := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("malformed response " + echo)
	})

	t.Run("token request", func(t *testing.T) {
		session, _ := callbackSession(t, newTestProvider(t, testServiceToken, &http.Client{Transport: failingClient}))

		_, err := session.FetchUser(context.Background())
		require.Error(t, err)
		assert.ErrorContains(t, err, "vk id token request: request failed")
		assertNoSecrets(t, err, secrets)
	})

	t.Run("user info request", func(t *testing.T) {
		fake := &fakeVK{token: validToken("")}
		working := fake.client(t).Transport
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/oauth2/user_info" {
				return failingClient(r)
			}
			return working.RoundTrip(r)
		})}
		session, _ := callbackSession(t, newTestProvider(t, testServiceToken, client))

		_, err := session.FetchUser(context.Background())
		require.Error(t, err)
		assert.ErrorContains(t, err, "vk id user info request: request failed")
		assertNoSecrets(t, err, secrets)
	})

	t.Run("canceled context", func(t *testing.T) {
		fake := &fakeVK{token: validToken("")}
		session, _ := callbackSession(t, newTestProvider(t, testServiceToken, fake.client(t)))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := session.FetchUser(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
		assertNoSecrets(t, err, secrets)
	})
}

func TestSession_FetchUser_WithoutCallback(t *testing.T) {
	fake := &fakeVK{token: validToken("")}
	provider := newTestProvider(t, testServiceToken, fake.client(t))
	session, err := provider.BeginAuth(context.Background(), testIntentID)
	require.NoError(t, err)

	_, err = session.FetchUser(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, oauth.ErrCodeMissing)

	// a session which did not pass CallbackSession has no provider
	_, err = (&Session{Code: testCode, State: "state", DeviceID: testDeviceID, CodeVerifier: testCodeVerifier}).FetchUser(context.Background())
	require.Error(t, err)
	assert.True(t, zerrors.IsErrorInvalidArgument(err))
	assert.Empty(t, fake.recorded())
}
