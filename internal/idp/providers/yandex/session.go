package yandex

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/zerrors"
)

var (
	_ idp.Session      = (*Session)(nil)
	_ idp.TokenSession = (*Session)(nil)
)

// Session wraps the [oauth.Session] of the callback.
// Errors of the wrapped session may contain response bodies of Yandex,
// therefore they are replaced by sanitized errors.
type Session struct {
	OAuthSession *oauth.Session
}

// GetAuth implements the [idp.Session] interface by calling the wrapped [oauth.Session].
func (s *Session) GetAuth(ctx context.Context) (idp.Auth, error) {
	return s.OAuthSession.GetAuth(ctx)
}

// PersistentParameters implements the [idp.Session] interface by calling the wrapped [oauth.Session].
func (s *Session) PersistentParameters() map[string]any {
	return s.OAuthSession.PersistentParameters()
}

// FetchUser implements the [idp.Session] interface.
// The code exchange and the user info request are done by the wrapped [oauth.Session].
// A user without an ID is an error.
func (s *Session) FetchUser(ctx context.Context) (idp.User, error) {
	fetched, err := s.OAuthSession.FetchUser(ctx)
	if err != nil {
		return nil, s.fetchError(err)
	}
	user, ok := fetched.(*User)
	if !ok || user == nil || strings.TrimSpace(user.ID) == "" {
		return nil, zerrors.ThrowInternal(errInvalidResponse, "EXTIDP-Yi2dF9", "Errors.User.ExternalIDP.LoginFailed")
	}
	return user, nil
}

// ExpiresAt implements the [idp.Session] interface by calling the wrapped [oauth.Session].
func (s *Session) ExpiresAt() time.Time {
	return s.OAuthSession.ExpiresAt()
}

// Tokens implements the [idp.TokenSession] interface.
func (s *Session) Tokens() *oidc.Tokens[*oidc.IDTokenClaims] {
	return s.OAuthSession.Tokens
}

func (s *Session) fetchError(err error) error {
	if errors.Is(err, oauth.ErrCodeMissing) {
		return zerrors.ThrowInvalidArgument(oauth.ErrCodeMissing, "EXTIDP-Yc5gH1", "Errors.Intent.ResponseInvalid")
	}
	if s.OAuthSession.Tokens == nil {
		return zerrors.ThrowInternal(
			fmt.Errorf("yandex token request: %w", sanitizedCause(err)),
			"EXTIDP-Yt4kN7", "Errors.User.ExternalIDP.LoginFailed",
		)
	}
	return zerrors.ThrowInternal(
		fmt.Errorf("yandex user info request: %w", sanitizedCause(err)),
		"EXTIDP-Yu7pS3", "Errors.User.ExternalIDP.LoginFailed",
	)
}
