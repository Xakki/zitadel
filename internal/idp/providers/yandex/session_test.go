package yandex

import (
	"context"
	"encoding/base64"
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
	testClientSecret = "s3cr3t-client-secret"
	testCode         = "s3cr3t-code"
	testCodeVerifier = "s3cr3t-code-verifier-0123456789-0123456789-abc"
	testAccessToken  = "s3cr3t-access-token"
	testRefreshToken = "s3cr3t-refresh-token"
	testRedirectURI  = "https://zitadel.example.com/idps/callback"
)

var secrets = []string{
	testClientSecret,
	testCode,
	testCodeVerifier,
	testAccessToken,
	testRefreshToken,
	base64.StdEncoding.EncodeToString([]byte("clientID:" + testClientSecret)),
}

// echo is a response body containing every secret, like a misbehaving upstream could send.
var echo = strings.Join(secrets, " ")

func validToken() response {
	return jsonResponse(http.StatusOK, `{"token_type":"bearer","access_token":"`+testAccessToken+`","refresh_token":"`+testRefreshToken+`","expires_in":3600}`)
}

func fixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/userinfo.json")
	require.NoError(t, err)
	return string(data)
}

func fixtureUser(t *testing.T) *User {
	t.Helper()
	user := new(User)
	require.NoError(t, json.Unmarshal([]byte(fixture(t)), user))
	return user
}

func callbackSession(t *testing.T, client *http.Client, code string) idp.Session {
	t.Helper()
	provider, err := New("clientID", testClientSecret, testRedirectURI, nil, client)
	require.NoError(t, err)
	session, err := provider.CallbackSession(code, url.Values{"state": {"123"}}, map[string]any{oauth.CodeVerifier: testCodeVerifier})
	require.NoError(t, err)
	return session
}

func TestSession_FetchUser(t *testing.T) {
	logs := captureLogs(t)
	fake := &fakeYandex{token: validToken(), userInfo: jsonResponse(http.StatusOK, fixture(t))}
	session := callbackSession(t, fake.client(t), testCode)

	user, err := session.FetchUser(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "1000034426", user.GetID())
	assert.Equal(t, domain.EmailAddress("default@example.com"), user.GetEmail())
	assert.True(t, user.IsEmailVerified())

	requests := fake.recorded()
	require.Len(t, requests, 2)

	assert.Equal(t, http.MethodPost, requests[0].method)
	assert.Equal(t, "https://oauth.yandex.com/token", requests[0].originalURL)
	form, err := url.ParseQuery(requests[0].body)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {testCode},
		"code_verifier": {testCodeVerifier},
		"redirect_uri":  {testRedirectURI},
	}, form)
	assert.True(t, strings.HasPrefix(requests[0].header.Get("Authorization"), "Basic "))

	assert.Equal(t, http.MethodGet, requests[1].method)
	assert.Equal(t, "https://login.yandex.ru/info?format=json", requests[1].originalURL)
	assert.Equal(t, "bearer "+testAccessToken, requests[1].header.Get("Authorization"))

	tokenSession, ok := session.(idp.TokenSession)
	require.True(t, ok)
	require.NotNil(t, tokenSession.Tokens())
	assert.Equal(t, testAccessToken, tokenSession.Tokens().AccessToken)
	assert.Equal(t, testRefreshToken, tokenSession.Tokens().RefreshToken)
	assert.WithinDuration(t, time.Now().Add(time.Hour), session.ExpiresAt(), time.Minute)

	for _, secret := range secrets {
		assert.NotContains(t, logs.String(), secret)
	}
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
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "yandex token request: unsuccessful response, status 400, error invalid_grant",
		},
		{
			name:         "token error response with unknown error code",
			token:        jsonResponse(http.StatusBadRequest, `{"error":"`+testCode+`","error_uri":"`+echo+`"}`),
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "yandex token request: unsuccessful response, status 400)",
		},
		{
			name:         "token server error",
			token:        textResponse(http.StatusInternalServerError, echo),
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "yandex token request: unsuccessful response, status 500)",
		},
		{
			name:         "token error with status ok",
			token:        jsonResponse(http.StatusOK, `{"error":"invalid_client","error_description":"`+echo+`"}`),
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "status 200, error invalid_client",
		},
		{
			name:         "token response not parsable",
			token:        jsonResponse(http.StatusOK, echo),
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "yandex token request: invalid response",
		},
		{
			name:         "token response without access token",
			token:        jsonResponse(http.StatusOK, `{"refresh_token":"`+testRefreshToken+`"}`),
			wantID:       "EXTIDP-Yt4kN7",
			wantContains: "yandex token request: invalid response",
		},
		{
			name:         "user info unauthorized",
			token:        validToken(),
			userInfo:     textResponse(http.StatusUnauthorized, echo),
			wantID:       "EXTIDP-Yu7pS3",
			wantContains: "yandex user info request: unsuccessful response, status 401)",
		},
		{
			name:         "user info error response",
			token:        validToken(),
			userInfo:     jsonResponse(http.StatusBadRequest, `{"error":"invalid_token","error_description":"`+echo+`"}`),
			wantID:       "EXTIDP-Yu7pS3",
			wantContains: "yandex user info request: unsuccessful response, error invalid_token",
		},
		{
			name:         "user info error response with unknown error code",
			token:        validToken(),
			userInfo:     jsonResponse(http.StatusBadRequest, `{"error":"`+testAccessToken+`"}`),
			wantID:       "EXTIDP-Yu7pS3",
			wantContains: "yandex user info request: unsuccessful response)",
		},
		{
			name:         "user info not parsable",
			token:        validToken(),
			userInfo:     jsonResponse(http.StatusOK, echo),
			wantID:       "EXTIDP-Yu7pS3",
			wantContains: "yandex user info request: invalid response",
		},
		{
			name:         "user info with unexpected type",
			token:        validToken(),
			userInfo:     jsonResponse(http.StatusOK, `{"id":1000034426,"login":"`+testAccessToken+`"}`),
			wantID:       "EXTIDP-Yu7pS3",
			wantContains: "yandex user info request: invalid response",
		},
		{
			name:         "user info null",
			token:        validToken(),
			userInfo:     jsonResponse(http.StatusOK, `null`),
			wantID:       "EXTIDP-Yi2dF9",
			wantContains: "invalid response",
		},
		{
			name:     "user info without id",
			token:    validToken(),
			userInfo: jsonResponse(http.StatusOK, `{"default_email":"user@example.com"}`),
			wantID:   "EXTIDP-Yi2dF9",
		},
		{
			name:     "user info with empty id",
			token:    validToken(),
			userInfo: jsonResponse(http.StatusOK, `{"id":""}`),
			wantID:   "EXTIDP-Yi2dF9",
		},
		{
			name:     "user info with blank id",
			token:    validToken(),
			userInfo: jsonResponse(http.StatusOK, `{"id":"  "}`),
			wantID:   "EXTIDP-Yi2dF9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			fake := &fakeYandex{token: tt.token, userInfo: tt.userInfo}
			session := callbackSession(t, fake.client(t), testCode)

			user, err := session.FetchUser(context.Background())
			require.Error(t, err)
			assert.Nil(t, user)
			assert.ErrorContains(t, err, "ID="+tt.wantID+" ")
			assert.ErrorContains(t, err, tt.wantContains)
			assertNoSecrets(t, err, secrets)
			for _, secret := range secrets {
				assert.NotContains(t, logs.String(), secret)
			}
		})
	}
}

func TestSession_FetchUser_TransportErrors(t *testing.T) {
	t.Run("transport error", func(t *testing.T) {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("malformed response " + echo)
		})}
		_, err := callbackSession(t, client, testCode).FetchUser(context.Background())
		require.Error(t, err)
		assert.ErrorContains(t, err, "yandex token request: request failed")
		assertNoSecrets(t, err, secrets)
	})

	t.Run("canceled context", func(t *testing.T) {
		fake := &fakeYandex{token: validToken()}
		session := callbackSession(t, fake.client(t), testCode)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := session.FetchUser(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
		assertNoSecrets(t, err, secrets)
	})

	t.Run("missing code", func(t *testing.T) {
		fake := &fakeYandex{token: validToken()}
		_, err := callbackSession(t, fake.client(t), "").FetchUser(context.Background())
		require.Error(t, err)
		assert.ErrorIs(t, err, oauth.ErrCodeMissing)
		assert.True(t, zerrors.IsErrorInvalidArgument(err))
		assert.Empty(t, fake.recorded())
	})
}

// T-YA-2
func TestUser_Mapping(t *testing.T) {
	type want struct {
		displayName string
		email       string
		verified    bool
		phone       string
		avatarURL   string
	}
	full := want{
		displayName: "ivan",
		email:       "default@example.com",
		verified:    true,
		phone:       "+70000000000",
		avatarURL:   "https://avatars.yandex.net/get-yapic/31804/synthetic-avatar-1/islands-200",
	}
	tests := []struct {
		name   string
		modify func(user *User)
		want   func() want
	}{
		{
			name: "all fields",
			want: func() want { return full },
		},
		{
			name:   "without default email the first email is used",
			modify: func(user *User) { user.DefaultEmail = "" },
			want: func() want {
				w := full
				w.email = "first@example.com"
				return w
			},
		},
		{
			name: "without email nothing is verified",
			modify: func(user *User) {
				user.DefaultEmail = ""
				user.Emails = nil
			},
			want: func() want {
				w := full
				w.email, w.verified = "", false
				return w
			},
		},
		{
			name: "empty email list entry is not verified",
			modify: func(user *User) {
				user.DefaultEmail = ""
				user.Emails = []string{""}
			},
			want: func() want {
				w := full
				w.email, w.verified = "", false
				return w
			},
		},
		{
			name:   "without display name the real name is used",
			modify: func(user *User) { user.DisplayName = "" },
			want: func() want {
				w := full
				w.displayName = "Ivan Testov"
				return w
			},
		},
		{
			name:   "empty avatar",
			modify: func(user *User) { user.IsAvatarEmpty = true },
			want: func() want {
				w := full
				w.avatarURL = ""
				return w
			},
		},
		{
			name:   "no avatar id",
			modify: func(user *User) { user.DefaultAvatarID = "" },
			want: func() want {
				w := full
				w.avatarURL = ""
				return w
			},
		},
		{
			name:   "no phone",
			modify: func(user *User) { user.DefaultPhone = nil },
			want: func() want {
				w := full
				w.phone = ""
				return w
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := fixtureUser(t)
			if tt.modify != nil {
				tt.modify(user)
			}
			w := tt.want()

			assert.Equal(t, "1000034426", user.GetID())
			assert.Equal(t, "Ivan", user.GetFirstName())
			assert.Equal(t, "Testov", user.GetLastName())
			assert.Equal(t, w.displayName, user.GetDisplayName())
			assert.Equal(t, "ivan.test", user.GetNickname())
			assert.Equal(t, "ivan.test", user.GetPreferredUsername())
			assert.Equal(t, domain.EmailAddress(w.email), user.GetEmail())
			assert.Equal(t, w.verified, user.IsEmailVerified())
			assert.Equal(t, domain.PhoneNumber(w.phone), user.GetPhone())
			assert.False(t, user.IsPhoneVerified())
			assert.Equal(t, language.Und, user.GetPreferredLanguage())
			assert.Equal(t, w.avatarURL, user.GetAvatarURL())
			assert.Empty(t, user.GetProfile())
		})
	}
}

// The user is stored as JSON with the intent and unmarshalled into [Provider.InitUser].
func TestUser_StoredRoundTrip(t *testing.T) {
	provider, err := New("clientID", "clientSecret", "redirectURI", nil, http.DefaultClient)
	require.NoError(t, err)
	user := fixtureUser(t)

	data, err := json.Marshal(user)
	require.NoError(t, err)
	restored := provider.InitUser()
	require.NoError(t, json.Unmarshal(data, restored))

	assert.Equal(t, user, restored)
}
