package idp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/logging"

	new_db "github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/cache/connector"
	"github.com/zitadel/zitadel/internal/command"
	sd "github.com/zitadel/zitadel/internal/config/systemdefaults"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/repository"
	"github.com/zitadel/zitadel/internal/form"
	"github.com/zitadel/zitadel/internal/id"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/apple"
	"github.com/zitadel/zitadel/internal/idp/providers/azuread"
	"github.com/zitadel/zitadel/internal/idp/providers/github"
	"github.com/zitadel/zitadel/internal/idp/providers/gitlab"
	"github.com/zitadel/zitadel/internal/idp/providers/google"
	"github.com/zitadel/zitadel/internal/idp/providers/jwt"
	"github.com/zitadel/zitadel/internal/idp/providers/ldap"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	openid "github.com/zitadel/zitadel/internal/idp/providers/oidc"
	saml2 "github.com/zitadel/zitadel/internal/idp/providers/saml"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	"github.com/zitadel/zitadel/internal/idp/providers/zitadel"
	repo_idp "github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/idpintent"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/zerrors"
)

const (
	extTestInstanceID  = "instance1"
	extTestIDPID       = "123456789"
	extTestIntentID    = "297346512345678901"
	extTestOtherIntent = "297346512345678902"
	extTestCallbackURL = "https://zitadel.example.com/idps/callback"

	// the queries of the URLs are the ones Login V2 starts a flow with, including its browser binding proof
	extTestSuccessURL = "https://login.example.com/idp/ext/process?flowFingerprint=PROOF.123_abc-def&organization=org1&requestId=oidc_V2_1"
	extTestFailureURL = "https://login.example.com/idp/ext/failure?flowFingerprint=PROOF.123_abc-def&organization=org1&requestId=oidc_V2_1"

	secretClientSecret = "SECRETclientsecret"
	secretServiceToken = "SECRETservicetoken"
	secretCode         = "SECRETauthcode"
	secretAccessToken  = "SECRETaccesstoken"
	secretRefreshToken = "SECRETrefreshtoken"
	secretIDToken      = "SECRETidtoken"
)

func Test_activeCallbackIntent(t *testing.T) {
	longState, stateHash, err := longstate.New(extTestIntentID)
	require.NoError(t, err)
	otherNonce, _, err := longstate.New(extTestIntentID)
	require.NoError(t, err)
	foreignState, _, err := longstate.New(extTestOtherIntent)
	require.NoError(t, err)

	vkArgs := map[string]any{oauth.CodeVerifier: "verifier", vkid.StateHashParam: stateHash}
	plainArgs := map[string]any{oauth.CodeVerifier: "verifier"}

	tests := []struct {
		name  string
		state string
		// args are the persistent parameters of the intent with the ID extTestIntentID
		args     map[string]any
		finished bool
		wantID   string
		want     bool
	}{
		{name: "long state, matching hash", state: longState, args: vkArgs, wantID: extTestIntentID, want: true},
		{name: "long state, matching hash, finished intent", state: longState, args: vkArgs, finished: true, wantID: extTestIntentID, want: true},
		{name: "plain state, plain intent", state: extTestIntentID, args: plainArgs, wantID: extTestIntentID, want: true},
		{name: "plain state, intent without parameters", state: extTestIntentID, wantID: extTestIntentID, want: true},
		{name: "plain state, finished plain intent", state: extTestIntentID, args: plainArgs, finished: true, wantID: extTestIntentID, want: true},

		{name: "tampered suffix", state: tamper(longState), args: vkArgs, wantID: extTestIntentID},
		{name: "tampered suffix, finished intent", state: tamper(longState), args: vkArgs, finished: true, wantID: extTestIntentID},
		{name: "another nonce for the same intent", state: otherNonce, args: vkArgs, wantID: extTestIntentID},
		{name: "upper case suffix", state: extTestIntentID + strings.ToUpper(strings.TrimPrefix(longState, extTestIntentID)), args: vkArgs},
		{name: "truncated suffix", state: longState[:len(longState)-1], args: vkArgs, wantID: longState[:len(longState)-1]},
		{name: "extended suffix", state: longState + "0", args: vkArgs, wantID: longState + "0"},
		{name: "removed suffix", state: extTestIntentID, args: vkArgs, wantID: extTestIntentID},
		{name: "removed suffix, finished intent", state: extTestIntentID, args: vkArgs, finished: true, wantID: extTestIntentID},
		{name: "state of another intent", state: foreignState, args: vkArgs, wantID: extTestOtherIntent},
		{name: "long state for an intent of another provider", state: longState, args: plainArgs, wantID: extTestIntentID},
		{name: "long state for an intent without parameters", state: longState, wantID: extTestIntentID},
		{name: "long state for a finished intent of another provider", state: longState, args: plainArgs, finished: true, wantID: extTestIntentID},
		{name: "empty stored hash", state: longState, args: map[string]any{vkid.StateHashParam: ""}, wantID: extTestIntentID},
		{name: "stored hash of wrong type", state: longState, args: map[string]any{vkid.StateHashParam: 1.0}, wantID: extTestIntentID},
		{name: "empty stored hash, plain state", state: extTestIntentID, args: map[string]any{vkid.StateHashParam: ""}, wantID: extTestIntentID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			intent := command.NewIDPIntentWriteModel(extTestIntentID, extTestInstanceID, 0)
			intent.IDPArguments = tt.args
			var finishedErr error
			if tt.finished {
				finishedErr = zerrors.ThrowInvalidArgument(nil, "IDP-Sfrgs", "Errors.Intent.NotStarted")
			}
			var queried string
			got, err := activeCallbackIntent(context.Background(), tt.state, func(_ context.Context, id string) (*command.IDPIntentWriteModel, error) {
				queried = id
				if id != extTestIntentID {
					return nil, zerrors.ThrowNotFound(nil, "IDP-gy3ctgkqe7", "Errors.Intent.NotStarted")
				}
				return intent, finishedErr
			})
			if tt.wantID != "" {
				assert.Equal(t, tt.wantID, queried)
			}
			if tt.want {
				assert.Same(t, intent, got)
				assert.Equal(t, finishedErr, err)
				return
			}
			assert.Nil(t, got, "nothing of the intent may be used")
			assert.True(t, zerrors.IsNotFound(err), "must be handled like an unknown state, got %v", err)
		})
	}

	t.Run("error without intent is passed on", func(t *testing.T) {
		queryErr := zerrors.ThrowInternal(nil, "TEST-1", "Errors.Internal")
		got, err := activeCallbackIntent(context.Background(), extTestIntentID, func(context.Context, string) (*command.IDPIntentWriteModel, error) {
			return nil, queryErr
		})
		assert.Nil(t, got)
		assert.Equal(t, queryErr, err)
	})
}

// Test_handleCallback_rejected drives the real callback handler with real commands and providers.
// Only the event store and the endpoints of the identity providers are fakes.
// Every case of this test is rejected before the handler looks up linked users, which needs a database.
func Test_handleCallback_rejected(t *testing.T) {
	type flow struct {
		state string
		query url.Values
	}
	// complete is the callback of a successful authentication at the identity provider
	complete := func(f *callbackFixture) flow {
		return flow{state: f.state, query: url.Values{"state": {f.state}, "code": {secretCode}, "device_id": {"device1"}}}
	}
	with := func(f *callbackFixture, change func(q url.Values)) flow {
		c := complete(f)
		change(c.query)
		return c
	}

	// outcome "unknown": answered like an unknown state, nothing is changed
	// outcome "failed": the intent is failed and the browser redirected to its failure URL
	// outcome "finished": the intent was already finished, only redirected to its failure URL
	const (
		unknown  = "unknown"
		failed   = "failed"
		finished = "finished"
	)
	tests := []struct {
		name     string
		provider domain.IDPType
		// events which follow the started event of the intent
		after     []func(f *callbackFixture) eventstore.Command
		callback  func(f *callbackFixture) flow
		outcome   string
		wantError string
	}{
		{
			name: "vk: tampered suffix", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				return with(f, func(q url.Values) { q.Set("state", tamper(f.state)) })
			},
		},
		{
			name: "vk: tampered suffix cannot fail the intent with a provider error", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				return flow{query: url.Values{"state": {tamper(f.state)}, "error": {"access_denied"}}}
			},
		},
		{
			name: "vk: truncated suffix", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				return with(f, func(q url.Values) { q.Set("state", f.state[:len(f.state)-1]) })
			},
		},
		{
			name: "vk: removed suffix", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				return with(f, func(q url.Values) { q.Set("state", extTestIntentID) })
			},
		},
		{
			name: "vk: plain intent id cannot fail the intent with a provider error", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(*callbackFixture) flow {
				return flow{query: url.Values{"state": {extTestIntentID}, "error": {"access_denied"}}}
			},
		},
		{
			name: "vk: another nonce", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				other, _, err := longstate.New(extTestIntentID)
				require.NoError(f.t, err)
				return with(f, func(q url.Values) { q.Set("state", other) })
			},
		},
		{
			name: "yandex: long state", provider: domain.IDPTypeYandex, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				long, _, err := longstate.New(extTestIntentID)
				require.NoError(f.t, err)
				return with(f, func(q url.Values) { q.Set("state", long) })
			},
		},
		{
			name: "generic oauth: long state", provider: domain.IDPTypeOAuth, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				long, _, err := longstate.New(extTestIntentID)
				require.NoError(f.t, err)
				return with(f, func(q url.Values) { q.Set("state", long) })
			},
		},
		{
			// the form parser reads the last state
			name: "yandex: a long state after the genuine one", provider: domain.IDPTypeYandex, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				long, _, err := longstate.New(extTestIntentID)
				require.NoError(f.t, err)
				return flow{query: url.Values{"state": {f.state, long}, "code": {secretCode}}}
			},
		},
		{
			// the provider rejects any long state of the query
			name: "yandex: a long state before the genuine one", provider: domain.IDPTypeYandex, outcome: failed, wantError: "EXTIDP-state",
			callback: func(f *callbackFixture) flow {
				long, _, err := longstate.New(extTestIntentID)
				require.NoError(f.t, err)
				return flow{query: url.Values{"state": {long, f.state}, "code": {secretCode}}}
			},
		},
		{
			name: "vk: a second state in the query", provider: domain.IDPTypeVKID, outcome: unknown,
			callback: func(f *callbackFixture) flow {
				return flow{query: url.Values{"state": {f.state, extTestIntentID}, "code": {secretCode}, "device_id": {"device1"}}}
			},
		},
		{
			name: "vk: missing device_id", provider: domain.IDPTypeVKID, outcome: failed, wantError: "EXTIDP-Vd9sP5",
			callback: func(f *callbackFixture) flow { return with(f, func(q url.Values) { q.Del("device_id") }) },
		},
		{
			name: "vk: empty device_id", provider: domain.IDPTypeVKID, outcome: failed, wantError: "EXTIDP-Vd9sP5",
			callback: func(f *callbackFixture) flow { return with(f, func(q url.Values) { q.Set("device_id", "") }) },
		},
		{
			name: "vk: device_id too long", provider: domain.IDPTypeVKID, outcome: failed, wantError: "EXTIDP-Vd9sP5",
			callback: func(f *callbackFixture) flow {
				return with(f, func(q url.Values) { q.Set("device_id", strings.Repeat("d", 201)) })
			},
		},
		{
			name: "vk: missing code", provider: domain.IDPTypeVKID, outcome: failed, wantError: "EXTIDP-Vc8mT2",
			callback: func(f *callbackFixture) flow { return with(f, func(q url.Values) { q.Del("code") }) },
		},
		{
			name: "vk: error of the provider with the matching state", provider: domain.IDPTypeVKID, outcome: failed, wantError: "access_denied",
			callback: func(f *callbackFixture) flow {
				return flow{query: url.Values{"state": {f.state}, "error": {"access_denied"}, "code": {secretCode}}}
			},
		},
		{
			name: "vk: replay of a succeeded intent", provider: domain.IDPTypeVKID, outcome: finished, wantError: "IDP-Sfrgs",
			after:    []func(*callbackFixture) eventstore.Command{succeededIntentEvent},
			callback: complete,
		},
		{
			name: "vk: replay of a consumed intent", provider: domain.IDPTypeVKID, outcome: finished, wantError: "IDP-Sfrgs",
			after:    []func(*callbackFixture) eventstore.Command{succeededIntentEvent, consumedIntentEvent},
			callback: complete,
		},
		{
			name: "vk: replay of a failed intent", provider: domain.IDPTypeVKID, outcome: finished, wantError: "IDP-Sfrgs",
			after:    []func(*callbackFixture) eventstore.Command{failedIntentEvent},
			callback: complete,
		},
		{
			name: "vk: forged state of a finished intent", provider: domain.IDPTypeVKID, outcome: unknown,
			after: []func(*callbackFixture) eventstore.Command{succeededIntentEvent},
			callback: func(f *callbackFixture) flow {
				return with(f, func(q url.Values) { q.Set("state", tamper(f.state)) })
			},
		},
		{
			name: "yandex: replay of a succeeded intent", provider: domain.IDPTypeYandex, outcome: finished, wantError: "IDP-Sfrgs",
			after:    []func(*callbackFixture) eventstore.Command{succeededIntentEvent},
			callback: complete,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCallbackFixture(t, tt.provider)
			for _, event := range tt.after {
				f.store.add(t, event(f))
			}
			callback := tt.callback(f)

			resp := f.callback(callback.query)

			assert.Empty(t, f.api.recorded(), "no request may be sent to the identity provider")
			pushed := f.store.pushedCommands()
			assert.NotContains(t, eventTypes(pushed), idpintent.SucceededEventType)
			switch tt.outcome {
			case unknown:
				assert.Equal(t, http.StatusBadRequest, resp.Code)
				assert.Empty(t, resp.Header().Get("Location"), "must not redirect to the URLs of the intent")
				assert.NotContains(t, resp.Body.String(), "PROOF")
				assert.Empty(t, pushed, "the intent must not be changed")
				// the intent can still be used by the legitimate callback
				intent, err := f.handler.commands.GetIntentWriteModel(f.ctx, extTestIntentID, "")
				require.NoError(t, err)
				if len(tt.after) == 0 {
					assert.Equal(t, domain.IDPIntentStateStarted, intent.State)
				}
			case failed:
				require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
				assert.Equal(t, []eventstore.EventType{idpintent.FailedEventType}, eventTypes(pushed))
				assertFailureRedirect(t, resp, tt.wantError)
				// a replay with the complete, genuine callback does not revive the intent
				replay := f.callback(complete(f).query)
				require.Equal(t, http.StatusFound, replay.Code)
				assertFailureRedirect(t, replay, "IDP-Sfrgs")
				assert.Equal(t, []eventstore.EventType{idpintent.FailedEventType}, eventTypes(f.store.pushedCommands()))
				assert.Empty(t, f.api.recorded())
			case finished:
				require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
				assert.Empty(t, pushed)
				assertFailureRedirect(t, resp, tt.wantError)
			}
			f.assertNoSecrets(resp)
		})
	}
}

// A form post carries the state in the body, while the providers verify the query.
// Mixing both must not bypass the verification.
func Test_handleCallback_formPost(t *testing.T) {
	f := newCallbackFixture(t, domain.IDPTypeVKID)
	body := url.Values{"state": {f.state}, "code": {secretCode}, "device_id": {"device1"}}
	req := httptest.NewRequest(http.MethodPost, callbackPath, strings.NewReader(body.Encode())).WithContext(f.ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp := httptest.NewRecorder()

	f.handler.handleCallback(resp, req)

	require.Equal(t, http.StatusFound, resp.Code)
	assertFailureRedirect(t, resp, "EXTIDP-state")
	assert.Equal(t, []eventstore.EventType{idpintent.FailedEventType}, eventTypes(f.store.pushedCommands()))
	assert.Empty(t, f.api.recorded())
	f.assertNoSecrets(resp)
}

// Errors of the identity providers end up in the failed event, the redirect and the logs.
// None of them may carry the credentials, tokens, the code or the code verifier,
// even if the identity provider echoes the request in its response.
func Test_handleCallback_providerErrorsCarryNoSecrets(t *testing.T) {
	echo := strings.Join([]string{secretClientSecret, secretServiceToken, secretCode, secretAccessToken, secretRefreshToken, secretIDToken}, " ")
	echoError := `{"error":"invalid_grant","error_description":"` + echo + ` VERIFIER"}`
	tokenResponse := `{"access_token":"` + secretAccessToken + `","refresh_token":"` + secretRefreshToken + `","id_token":"` + secretIDToken + `","token_type":"Bearer","expires_in":3600}`

	tests := []struct {
		name      string
		provider  domain.IDPType
		responses map[string]fakeResponse
		wantError string
		wantCalls int
	}{
		{
			name: "vk: token endpoint", provider: domain.IDPTypeVKID, wantError: "EXTIDP-Vt3nQ6", wantCalls: 1,
			responses: map[string]fakeResponse{"id.vk.ru/oauth2/auth": {status: http.StatusBadRequest, body: echoError}},
		},
		{
			name: "vk: user info endpoint", provider: domain.IDPTypeVKID, wantError: "EXTIDP-Vu9kD1", wantCalls: 2,
			responses: map[string]fakeResponse{
				"id.vk.ru/oauth2/auth":      {status: http.StatusOK, body: tokenResponse},
				"id.vk.ru/oauth2/user_info": {status: http.StatusUnauthorized, body: echoError},
			},
		},
		{
			name: "vk: another state in the token response", provider: domain.IDPTypeVKID, wantError: "EXTIDP-state", wantCalls: 1,
			responses: map[string]fakeResponse{"id.vk.ru/oauth2/auth": {status: http.StatusOK, body: `{"access_token":"` + secretAccessToken + `","state":"` + echo + `"}`}},
		},
		{
			name: "yandex: token endpoint", provider: domain.IDPTypeYandex, wantError: "EXTIDP-Yt4kN7", wantCalls: 1,
			responses: map[string]fakeResponse{"oauth.yandex.com/token": {status: http.StatusBadRequest, body: echoError}},
		},
		{
			name: "yandex: user info endpoint", provider: domain.IDPTypeYandex, wantError: "EXTIDP-Yu7pS3", wantCalls: 2,
			responses: map[string]fakeResponse{
				"oauth.yandex.com/token": {status: http.StatusOK, body: tokenResponse},
				"login.yandex.ru/info":   {status: http.StatusUnauthorized, body: echoError},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newCallbackFixture(t, tt.provider)
			f.api.responses = tt.responses

			resp := f.callback(url.Values{"state": {f.state}, "code": {secretCode}, "device_id": {"device1"}})

			require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
			assertFailureRedirect(t, resp, tt.wantError)
			// with Yandex, the oauth library may repeat a token request with another client authentication
			assert.GreaterOrEqual(t, len(f.api.recorded()), tt.wantCalls)
			assert.Equal(t, []eventstore.EventType{idpintent.FailedEventType}, eventTypes(f.store.pushedCommands()))
			f.assertNoSecrets(resp)
		})
	}
}

// Test_callbackSteps_success runs the steps of a successful callback. [Handler.handleCallback] additionally looks up
// a linked user between fetchIDPUserFromCode and SucceedIDPIntent, which needs a database.
func Test_callbackSteps_success(t *testing.T) {
	tokenResponse := `{"access_token":"` + secretAccessToken + `","refresh_token":"` + secretRefreshToken + `","id_token":"` + secretIDToken + `","token_type":"Bearer","expires_in":3600}`
	tests := []struct {
		provider     domain.IDPType
		responses    map[string]fakeResponse
		wantUserID   string
		wantVerified bool
		wantIDToken  string
	}{
		{
			provider: domain.IDPTypeVKID,
			responses: map[string]fakeResponse{
				"id.vk.ru/oauth2/auth":      {status: http.StatusOK, body: tokenResponse},
				"id.vk.ru/oauth2/user_info": {status: http.StatusOK, body: `{"user":{"user_id":4242,"first_name":"Ivan","email":"ivan@example.com","verified":true}}`},
			},
			wantUserID:  "4242",
			wantIDToken: secretIDToken,
		},
		{
			provider: domain.IDPTypeYandex,
			responses: map[string]fakeResponse{
				"oauth.yandex.com/token": {status: http.StatusOK, body: tokenResponse},
				"login.yandex.ru/info":   {status: http.StatusOK, body: `{"id":"1000034426","login":"ivan","default_email":"ivan@yandex.ru"}`},
			},
			wantUserID:   "1000034426",
			wantVerified: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.provider.DisplayName(), func(t *testing.T) {
			f := newCallbackFixture(t, tt.provider)
			f.api.responses = tt.responses
			query := url.Values{"state": {f.state}, "code": {secretCode}, "device_id": {"device1"}}

			intent, err := activeCallbackIntent(f.ctx, f.state, f.handler.commands.GetActiveIntent)
			require.NoError(t, err)
			require.Equal(t, extTestIntentID, intent.AggregateID)
			provider, err := f.handler.getProvider(f.ctx, intent.IDPID)
			require.NoError(t, err)

			user, session, err := f.handler.fetchIDPUserFromCode(f.ctx, provider, secretCode, "", intent.IDPArguments, f.state, query)
			require.NoError(t, err)
			assert.Equal(t, tt.wantUserID, user.GetID())
			assert.Equal(t, tt.wantVerified, user.IsEmailVerified())

			requests := f.api.recorded()
			require.Len(t, requests, 2)
			form, err := url.ParseQuery(requests[0].body)
			require.NoError(t, err)
			assert.Equal(t, f.verifier, form.Get("code_verifier"))
			assert.Equal(t, secretCode, form.Get("code"))
			assert.Equal(t, extTestCallbackURL, form.Get("redirect_uri"))
			if tt.provider == domain.IDPTypeVKID {
				// the callback query reached the provider
				assert.Equal(t, "device1", form.Get("device_id"))
				assert.Equal(t, f.state, form.Get("state"))
				assert.Equal(t, secretServiceToken, form.Get("service_token"))
			}

			token, err := f.handler.commands.SucceedIDPIntent(f.ctx, intent, user, session, "")
			require.NoError(t, err)

			pushed := f.store.pushedCommands()
			require.Equal(t, []eventstore.EventType{idpintent.SucceededEventType}, eventTypes(pushed))
			succeeded, ok := pushed[0].(*idpintent.SucceededEvent)
			require.True(t, ok)
			for _, stored := range []struct {
				value *crypto.CryptoValue
				plain string
			}{{succeeded.IDPAccessToken, secretAccessToken}, {succeeded.IDPRefreshToken, secretRefreshToken}} {
				require.NotNil(t, stored.value, "the tokens of the session must not be dropped")
				assert.NotContains(t, string(stored.value.Crypted), stored.plain)
				plain, err := crypto.DecryptString(stored.value, f.alg)
				require.NoError(t, err)
				assert.Equal(t, stored.plain, plain)
			}
			// the OAuth 2.0 flow of Yandex does not read an ID token
			assert.Equal(t, tt.wantIDToken, succeeded.IDPIDToken)

			// the query of the stored success URL, with the flow proof of Login V2, is kept
			resp := httptest.NewRecorder()
			redirectToSuccessURL(resp, httptest.NewRequest(http.MethodGet, callbackPath, nil), intent, token, "")
			location, err := url.Parse(resp.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, url.Values{
				"flowFingerprint": {"PROOF.123_abc-def"},
				"organization":    {"org1"},
				"requestId":       {"oidc_V2_1"},
				"id":              {extTestIntentID},
				"token":           {token},
			}, location.Query())
			f.assertNoSecrets(resp)

			// a replay of the genuine callback does not create a second session
			replay := f.callback(query)
			require.Equal(t, http.StatusFound, replay.Code)
			assertFailureRedirect(t, replay, "IDP-Sfrgs")
			assert.Len(t, f.store.pushedCommands(), 1)
			assert.Len(t, f.api.recorded(), 2)
		})
	}
}

// The providers upstream knows are handled by their own cases. They must not implement the optional interfaces,
// so that no hook changes their behaviour.
func Test_upstreamProvidersImplementNoExtensionInterfaces(t *testing.T) {
	providers := []idp.Provider{
		new(oauth.Provider), new(openid.Provider), new(jwt.Provider), new(ldap.Provider), new(saml2.Provider),
		new(azuread.Provider), new(github.Provider), new(gitlab.Provider), new(google.Provider),
		new(apple.Provider), new(zitadel.Provider),
	}
	for _, provider := range providers {
		_, isCallback := provider.(idp.CallbackSessionProvider)
		assert.False(t, isCallback, "%T", provider)
		_, isInitializer := provider.(idp.UserInitializer)
		assert.False(t, isInitializer, "%T", provider)
	}
	for _, provider := range []idp.Provider{new(vkid.Provider), new(yandex.Provider)} {
		_, isCallback := provider.(idp.CallbackSessionProvider)
		assert.True(t, isCallback, "%T", provider)
	}
}

func Test_fetchIDPUserFromCode_extensionHooks(t *testing.T) {
	longState, _, err := longstate.New(extTestIntentID)
	require.NoError(t, err)
	query := url.Values{"state": {longState}, "code": {"code"}, "device_id": {"device"}}

	t.Run("long state for providers which cannot verify it", func(t *testing.T) {
		for _, provider := range []idp.Provider{
			new(oauth.Provider), new(openid.Provider), new(azuread.Provider), new(github.Provider),
			&gitlab.Provider{}, &google.Provider{}, &zitadel.Provider{}, new(apple.Provider),
			new(jwt.Provider), new(ldap.Provider), new(saml2.Provider),
		} {
			user, session, err := new(Handler).fetchIDPUserFromCode(context.Background(), provider, "code", "", nil, longState, query)
			assert.ErrorIs(t, err, zerrors.ThrowInvalidArgument(nil, "EXTIDP-Cb7nR3", "Errors.Intent.ResponseInvalid"), "%T", provider)
			assert.Nil(t, user, "%T", provider)
			assert.Nil(t, session, "%T", provider)
		}
	})

	t.Run("unknown provider type stays unimplemented", func(t *testing.T) {
		_, session, err := new(Handler).fetchIDPUserFromCode(context.Background(), nil, "code", "", nil, extTestIntentID, query)
		assert.True(t, zerrors.IsUnimplemented(err))
		assert.Nil(t, session)
	})

	t.Run("types without callback keep their error", func(t *testing.T) {
		for _, provider := range []idp.Provider{new(jwt.Provider), new(ldap.Provider), new(saml2.Provider)} {
			_, _, err := new(Handler).fetchIDPUserFromCode(context.Background(), provider, "code", "", nil, extTestIntentID, query)
			assert.ErrorIs(t, err, zerrors.ThrowInvalidArgument(nil, "IDP-52jmn", "Errors.ExternalIDP.IDPTypeNotImplemented"), "%T", provider)
		}
	})

	t.Run("CallbackSession receives the query and the stored parameters", func(t *testing.T) {
		provider := &recordingProvider{err: errors.New("stop")}
		args := map[string]any{"key": "value"}
		_, _, err := new(Handler).fetchIDPUserFromCode(context.Background(), provider, "code", "", args, longState, query)
		assert.Equal(t, provider.err, err)
		assert.Equal(t, "code", provider.code)
		assert.Equal(t, query, provider.query)
		assert.Equal(t, args, provider.args)
	})
}

type recordingProvider struct {
	idp.Provider
	code  string
	query url.Values
	args  map[string]any
	err   error
}

func (p *recordingProvider) CallbackSession(code string, query url.Values, args map[string]any) (idp.Session, error) {
	p.code, p.query, p.args = code, query, args
	return nil, p.err
}

// tamper changes the last character of a long state.
func tamper(state string) string {
	last := "0"
	if strings.HasSuffix(state, last) {
		last = "1"
	}
	return state[:len(state)-1] + last
}

func eventTypes(commands []eventstore.Command) []eventstore.EventType {
	types := make([]eventstore.EventType, len(commands))
	for i, cmd := range commands {
		types[i] = cmd.Type()
	}
	return types
}

// assertFailureRedirect checks the redirect to the stored failure URL, whose query,
// with the flow proof of Login V2, must be kept.
func assertFailureRedirect(t *testing.T, resp *httptest.ResponseRecorder, wantError string) {
	t.Helper()
	location, err := url.Parse(resp.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://login.example.com/idp/ext/failure", location.Scheme+"://"+location.Host+location.Path)
	query := location.Query()
	assert.Equal(t, wantError, query.Get(paramError))
	assert.Equal(t, extTestIntentID, query.Get(paramIntentID))
	assert.Equal(t, "PROOF.123_abc-def", query.Get("flowFingerprint"))
	assert.Equal(t, "org1", query.Get("organization"))
	assert.Equal(t, "oidc_V2_1", query.Get("requestId"))
	assert.Empty(t, query.Get(paramToken))
	assert.Empty(t, query.Get(paramUserID))
}

type callbackFixture struct {
	t       *testing.T
	ctx     context.Context
	handler *Handler
	store   *memoryEventstore
	api     *fakeProviderAPI
	alg     crypto.AuthEncryptionAlgorithm
	logs    *lockedBuffer

	// state and verifier are the ones of the authorization request created by the provider
	state    string
	verifier string
}

// newCallbackFixture stores an identity provider and an intent which was started with it,
// using the state and the persistent parameters of the real [idp.Provider.BeginAuth].
func newCallbackFixture(t *testing.T, providerType domain.IDPType) *callbackFixture {
	t.Helper()
	f := &callbackFixture{
		t:     t,
		ctx:   authz.WithInstanceID(context.Background(), extTestInstanceID),
		store: new(memoryEventstore),
		api:   new(fakeProviderAPI),
		alg:   xorAlgorithm{},
		logs:  captureCallbackLogs(t),
	}
	es := eventstore.NewEventstore(&eventstore.Config{Querier: f.store, Pusher: f.store})
	if id.GeneratorConfig == nil {
		// the commands create an ID generator, which needs a machine identification
		id.GeneratorConfig = &id.Config{Identification: id.Identification{Hostname: id.Hostname{Enabled: true}}}
	}
	hasher := crypto.HashConfig{Hasher: crypto.HasherConfig{Algorithm: crypto.HashNameBcrypt, Params: map[string]any{"cost": 4}}}
	commands, err := command.StartCommands(context.Background(), es, connector.Connectors{},
		sd.SystemDefaults{SecretHasher: hasher, PasswordHasher: hasher},
		nil, nil, nil, "zitadel.example.com", true, 443,
		f.alg, nil, nil, nil, nil, nil, nil, nil,
		nil, &http.Client{Transport: f.api}, nil, nil, 0, 0, 0, nil, nil, nil,
	)
	require.NoError(t, err)
	f.handler = &Handler{
		commands:            commands,
		parser:              form.NewParser(),
		encryptionAlgorithm: f.alg,
		callbackURL:         func(context.Context) string { return extTestCallbackURL },
		samlRootURL:         func(context.Context, string) string { return "" },
	}

	encrypt := func(secret string) *crypto.CryptoValue {
		value, err := crypto.Encrypt([]byte(secret), f.alg)
		require.NoError(t, err)
		return value
	}
	agg := &instance.NewAggregate(extTestInstanceID).Aggregate
	switch providerType {
	case domain.IDPTypeVKID:
		f.store.add(t, instance.NewVKIDIDPAddedEvent(f.ctx, agg, extTestIDPID, "VK ID", "vk-client", encrypt(secretServiceToken), []string{"email"}, repo_idp.Options{}))
	case domain.IDPTypeYandex:
		f.store.add(t, instance.NewYandexIDPAddedEvent(f.ctx, agg, extTestIDPID, "Yandex", "yandex-client", encrypt(secretClientSecret), []string{"login:email"}, repo_idp.Options{}))
	case domain.IDPTypeOAuth:
		f.store.add(t, instance.NewOAuthIDPAddedEvent(f.ctx, agg, extTestIDPID, "OAuth", "client", encrypt(secretClientSecret),
			"https://idp.example.com/authorize", "https://idp.example.com/token", "https://idp.example.com/user", "id", nil, true, repo_idp.Options{}))
	default:
		t.Fatalf("unsupported provider type %d", providerType)
	}

	provider, err := commands.GetProvider(f.ctx, extTestIDPID, extTestCallbackURL, "")
	require.NoError(t, err)
	session, err := provider.BeginAuth(f.ctx, extTestIntentID)
	require.NoError(t, err)
	auth, err := session.GetAuth(f.ctx)
	require.NoError(t, err)
	redirect, ok := auth.(*idp.RedirectAuth)
	require.True(t, ok)
	authURL, err := url.Parse(redirect.RedirectURL)
	require.NoError(t, err)
	f.state = authURL.Query().Get("state")
	require.NotEmpty(t, f.state)
	f.verifier, _ = session.PersistentParameters()[oauth.CodeVerifier].(string)
	require.NotEmpty(t, f.verifier)
	for _, secret := range []string{secretClientSecret, secretServiceToken, f.verifier} {
		require.NotContains(t, redirect.RedirectURL, secret)
	}

	successURL, err := url.Parse(extTestSuccessURL)
	require.NoError(t, err)
	failureURL, err := url.Parse(extTestFailureURL)
	require.NoError(t, err)
	f.store.add(t, idpintent.NewStartedEvent(f.ctx, intentAggregate(extTestIntentID), successURL, failureURL, extTestIDPID, "", session.PersistentParameters()))
	return f
}

func (f *callbackFixture) callback(query url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, callbackPath+"?"+query.Encode(), nil).WithContext(f.ctx)
	resp := httptest.NewRecorder()
	f.handler.handleCallback(resp, req)
	return resp
}

// assertNoSecrets checks the response, the logs and the reasons of the failed events.
func (f *callbackFixture) assertNoSecrets(resp *httptest.ResponseRecorder) {
	f.t.Helper()
	location := resp.Header().Get("Location")
	unescaped, err := url.QueryUnescape(location)
	require.NoError(f.t, err)
	outputs := map[string]string{
		"body":     resp.Body.String(),
		"location": location + " " + unescaped,
		"logs":     f.logs.String(),
	}
	for _, cmd := range f.store.pushedCommands() {
		if failedEvent, ok := cmd.(*idpintent.FailedEvent); ok {
			outputs["failure reason"] += failedEvent.Reason
		}
	}
	for name, output := range outputs {
		for _, secret := range []string{secretClientSecret, secretServiceToken, secretCode, secretAccessToken, secretRefreshToken, secretIDToken, f.verifier} {
			assert.NotContains(f.t, output, secret, name)
		}
	}
}

func intentAggregate(id string) *eventstore.Aggregate {
	agg := &idpintent.NewAggregate(id, extTestInstanceID).Aggregate
	agg.InstanceID = extTestInstanceID
	return agg
}

func succeededIntentEvent(f *callbackFixture) eventstore.Command {
	return idpintent.NewSucceededEvent(f.ctx, intentAggregate(extTestIntentID), []byte(`{}`), "external", "name", "", nil, nil, "", time.Time{})
}

func consumedIntentEvent(f *callbackFixture) eventstore.Command {
	return idpintent.NewConsumedEvent(f.ctx, intentAggregate(extTestIntentID))
}

func failedIntentEvent(f *callbackFixture) eventstore.Command {
	return idpintent.NewFailedEvent(f.ctx, intentAggregate(extTestIntentID), "reason")
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// captureCallbackLogs records the logs of the handler (zitadel/logging) and of slog.
// The opt-in log stream of pushed events, which the default configuration marks as sensitive and disables,
// is not enabled.
func captureCallbackLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buffer := new(lockedBuffer)
	defaultLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))
	logging.SetOutput(buffer)
	t.Cleanup(func() {
		logging.SetOutput(os.Stderr)
		slog.SetDefault(defaultLogger)
	})
	return buffer
}

type fakeResponse struct {
	status int
	body   string
}

type fakeRequest struct {
	url  string
	body string
}

// fakeProviderAPI answers the requests to the identity providers. No request leaves the process.
type fakeProviderAPI struct {
	mu        sync.Mutex
	responses map[string]fakeResponse // by host and path
	requests  []fakeRequest
}

func (a *fakeProviderAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	a.requests = append(a.requests, fakeRequest{url: req.URL.String(), body: string(body)})
	response, ok := a.responses[req.URL.Host+req.URL.Path]
	if !ok {
		response = fakeResponse{status: http.StatusNotFound}
	}
	return &http.Response{
		StatusCode: response.status,
		Status:     http.StatusText(response.status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(response.body)),
		Request:    req,
	}, nil
}

func (a *fakeProviderAPI) recorded() []fakeRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.requests)
}

// memoryEventstore keeps the events in memory and applies the filters of the search queries,
// so that a command sees what earlier requests pushed.
type memoryEventstore struct {
	mu     sync.Mutex
	events []eventstore.Event
	pushed []eventstore.Command
}

func (s *memoryEventstore) add(t *testing.T, commands ...eventstore.Command) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cmd := range commands {
		event, err := repositoryEvent(cmd)
		require.NoError(t, err)
		s.events = append(s.events, event)
	}
}

func (s *memoryEventstore) pushedCommands() []eventstore.Command {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.pushed)
}

func repositoryEvent(cmd eventstore.Command) (*repository.Event, error) {
	data, err := eventstore.EventData(cmd)
	if err != nil {
		return nil, err
	}
	return &repository.Event{
		InstanceID:    cmd.Aggregate().InstanceID,
		CreationDate:  time.Now(),
		Typ:           cmd.Type(),
		Data:          data,
		EditorUser:    cmd.Creator(),
		Version:       cmd.Aggregate().Version,
		AggregateID:   cmd.Aggregate().ID,
		AggregateType: cmd.Aggregate().Type,
		ResourceOwner: sql.NullString{String: cmd.Aggregate().ResourceOwner, Valid: true},
	}, nil
}

func (s *memoryEventstore) Push(_ context.Context, _ new_db.QueryExecutor, commands ...eventstore.Command) ([]eventstore.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pushed := make([]eventstore.Event, len(commands))
	for i, cmd := range commands {
		event, err := repositoryEvent(cmd)
		if err != nil {
			return nil, err
		}
		s.events = append(s.events, event)
		s.pushed = append(s.pushed, cmd)
		pushed[i] = event
	}
	return pushed, nil
}

func (s *memoryEventstore) FilterToReducer(ctx context.Context, searchQuery *eventstore.SearchQueryBuilder, reducer eventstore.Reducer) error {
	s.mu.Lock()
	events := slices.Clone(s.events)
	s.mu.Unlock()
	for _, event := range events {
		if !matches(searchQuery, event) {
			continue
		}
		if err := reducer(event); err != nil {
			return err
		}
	}
	return nil
}

func matches(searchQuery *eventstore.SearchQueryBuilder, event eventstore.Event) bool {
	return slices.ContainsFunc(searchQuery.GetQueries(), func(query *eventstore.SearchQuery) bool {
		if types := query.GetAggregateTypes(); len(types) > 0 && !slices.Contains(types, event.Aggregate().Type) {
			return false
		}
		if ids := query.GetAggregateIDs(); len(ids) > 0 && !slices.Contains(ids, event.Aggregate().ID) {
			return false
		}
		if types := query.GetEventTypes(); len(types) > 0 && !slices.Contains(types, event.Type()) {
			return false
		}
		var data map[string]any
		if err := json.Unmarshal(event.DataAsBytes(), &data); err != nil && len(query.GetEventData()) > 0 {
			return false
		}
		for key, value := range query.GetEventData() {
			if data[key] != value {
				return false
			}
		}
		return true
	})
}

func (*memoryEventstore) Health(context.Context) error { return nil }

func (*memoryEventstore) LatestPosition(context.Context, *eventstore.SearchQueryBuilder) (decimal.Decimal, error) {
	return decimal.Decimal{}, nil
}

func (*memoryEventstore) InstanceIDs(context.Context, *eventstore.SearchQueryBuilder) ([]string, error) {
	return nil, nil
}

func (*memoryEventstore) Client() *database.DB { return nil }

// xorAlgorithm is a reversible stand-in for the encryption of the identity provider secrets.
type xorAlgorithm struct{}

func xor(value []byte) []byte {
	out := make([]byte, len(value))
	for i, b := range value {
		out[i] = b ^ 0xa5
	}
	return out
}

func (xorAlgorithm) Algorithm() string                    { return "xor" }
func (xorAlgorithm) EncryptionKeyID() string              { return "key" }
func (xorAlgorithm) DecryptionKeyIDs() []string           { return []string{"key"} }
func (xorAlgorithm) Encrypt(value []byte) ([]byte, error) { return xor(value), nil }
func (xorAlgorithm) Decrypt(v []byte, _ string) ([]byte, error) {
	return xor(v), nil
}
func (xorAlgorithm) DecryptString(v []byte, _ string) (string, error) {
	return string(xor(v)), nil
}
func (xorAlgorithm) EncryptToken(token string) (string, error) { return "enc:" + token, nil }
func (xorAlgorithm) DecryptToken(token string) (string, error) {
	return strings.TrimPrefix(token, "enc:"), nil
}
func (xorAlgorithm) LegacyTokenEnabled() bool { return false }
