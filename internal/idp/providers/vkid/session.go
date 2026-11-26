package vkid

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/longstate"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// maxResponseSize limits the size of a user info response.
const maxResponseSize = 1 << 20

var (
	_ idp.Session      = (*Session)(nil)
	_ idp.TokenSession = (*Session)(nil)
)

// Session is the [idp.Session] implementation for VK ID.
//
// A session of [Provider.BeginAuth] holds the AuthURL, CodeVerifier and StateHash.
// A session of [Provider.CallbackSession] additionally holds the Code, State and DeviceID
// and can fetch the user.
type Session struct {
	AuthURL      string
	CodeVerifier string
	StateHash    string
	Code         string
	State        string
	DeviceID     string

	provider *Provider
	tokens   *oidc.Tokens[*oidc.IDTokenClaims]
}

// GetAuth implements the [idp.Session] interface.
func (s *Session) GetAuth(_ context.Context) (idp.Auth, error) {
	return idp.Redirect(s.AuthURL)
}

// PersistentParameters implements the [idp.Session] interface.
func (s *Session) PersistentParameters() map[string]any {
	return map[string]any{
		oauth.CodeVerifier: s.CodeVerifier,
		StateHashParam:     s.StateHash,
	}
}

// FetchUser implements the [idp.Session] interface.
// It exchanges the code for tokens if needed and then requests the user info.
// A user without an ID is an error.
func (s *Session) FetchUser(ctx context.Context) (idp.User, error) {
	if s.tokens == nil {
		if err := s.exchange(ctx); err != nil {
			return nil, err
		}
	}
	user, err := s.userInfo(ctx)
	if err != nil {
		return nil, err
	}
	return user, nil
}

// ExpiresAt implements the [idp.Session] interface.
// It returns the expiry of the access token.
func (s *Session) ExpiresAt() time.Time {
	if s.tokens == nil {
		return time.Time{}
	}
	return s.tokens.Expiry
}

// Tokens implements the [idp.TokenSession] interface.
// The IDToken is passed on as returned by VK ID. It is NOT validated,
// so its content must not be trusted. IDTokenClaims are never set.
func (s *Session) Tokens() *oidc.Tokens[*oidc.IDTokenClaims] {
	return s.tokens
}

func (s *Session) exchange(ctx context.Context) error {
	if s.Code == "" {
		return zerrors.ThrowInvalidArgument(oauth.ErrCodeMissing, "EXTIDP-Vm2rW7", "Errors.Intent.ResponseInvalid")
	}
	if s.provider == nil || s.State == "" || s.DeviceID == "" || s.CodeVerifier == "" {
		return zerrors.ThrowInvalidArgument(nil, "EXTIDP-Vs5hL3", "Errors.Intent.ResponseInvalid")
	}

	options := []oauth2.AuthCodeOption{
		oauth2.VerifierOption(s.CodeVerifier),
		oauth2.SetAuthURLParam("device_id", s.DeviceID),
		oauth2.SetAuthURLParam("state", s.State),
	}
	if s.provider.serviceToken != "" {
		options = append(options, oauth2.SetAuthURLParam("service_token", s.provider.serviceToken))
	}
	token, err := s.provider.oauthConfig().Exchange(
		context.WithValue(ctx, oauth2.HTTPClient, s.provider.httpClient),
		s.Code,
		options...,
	)
	if err != nil {
		return zerrors.ThrowInternal(
			fmt.Errorf("vk id token request: %w", sanitizedCause(err)),
			"EXTIDP-Vt3nQ6", "Errors.User.ExternalIDP.LoginFailed",
		)
	}
	// VK ID asks to treat a response with another state as compromised.
	if returned := token.Extra("state"); returned != nil && returned != "" {
		state, ok := returned.(string)
		if !ok || !longstate.Verify(state, s.StateHash) {
			return zerrors.ThrowInvalidArgument(nil, "EXTIDP-state", "Errors.Intent.ResponseInvalid")
		}
	}

	idToken, _ := token.Extra("id_token").(string)
	s.tokens = &oidc.Tokens[*oidc.IDTokenClaims]{Token: token, IDToken: idToken}
	return nil
}

type userInfoResponse struct {
	User  *User  `json:"user"`
	Error string `json:"error"`
}

func (s *Session) userInfo(ctx context.Context) (*User, error) {
	user, err := s.requestUserInfo(ctx)
	if err != nil {
		return nil, zerrors.ThrowInternal(
			fmt.Errorf("vk id user info request: %w", err),
			"EXTIDP-Vu9kD1", "Errors.User.ExternalIDP.LoginFailed",
		)
	}
	return user, nil
}

// requestUserInfo only returns sanitized errors.
func (s *Session) requestUserInfo(ctx context.Context) (*User, error) {
	form := url.Values{
		"client_id":    {s.provider.clientID},
		"access_token": {s.tokens.AccessToken},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, userInfoURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, sanitizedCause(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := s.provider.httpClient.Do(req)
	if err != nil {
		return nil, sanitizedCause(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, sanitizedCause(err)
	}

	var response userInfoResponse
	decodeErr := json.Unmarshal(body, &response)
	if resp.StatusCode != http.StatusOK || response.Error != "" {
		return nil, newResponseError(resp.StatusCode, response.Error)
	}
	if decodeErr != nil {
		return nil, errInvalidResponse
	}
	if response.User == nil || !response.User.UserID.isSet() {
		return nil, errUserIDMissing
	}
	return response.User, nil
}
