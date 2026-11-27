package command

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"

	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
)

type tokenSessionStub struct {
	idp.Session
	tokens *oidc.Tokens[*oidc.IDTokenClaims]
}

func (s tokenSessionStub) Tokens() *oidc.Tokens[*oidc.IDTokenClaims] { return s.tokens }

func (s tokenSessionStub) ExpiresAt() time.Time { return time.Time{} }

type sessionWithoutTokens struct{ idp.Session }

func (sessionWithoutTokens) PersistentParameters() map[string]any { return nil }

func (sessionWithoutTokens) FetchUser(context.Context) (idp.User, error) { return nil, nil }

// Sessions without a dedicated case provide their tokens with [idp.TokenSession].
func Test_tokensForSucceededIDPIntent_tokenSession(t *testing.T) {
	tokens := &oidc.Tokens[*oidc.IDTokenClaims]{
		Token:   &oauth2.Token{AccessToken: "accessToken", RefreshToken: "refreshToken"},
		IDToken: "idToken",
	}
	encrypted := func(value string) *crypto.CryptoValue {
		return &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte(value)}
	}
	tests := []struct {
		name        string
		session     idp.Session
		wantAccess  *crypto.CryptoValue
		wantRefresh *crypto.CryptoValue
		wantIDToken string
	}{
		{
			name:       "yandex",
			session:    &yandex.Session{OAuthSession: &oauth.Session{Tokens: tokens}},
			wantAccess: encrypted("accessToken"), wantRefresh: encrypted("refreshToken"), wantIDToken: "idToken",
		},
		{
			name:       "any token session",
			session:    tokenSessionStub{tokens: tokens},
			wantAccess: encrypted("accessToken"), wantRefresh: encrypted("refreshToken"), wantIDToken: "idToken",
		},
		{name: "yandex without tokens", session: &yandex.Session{OAuthSession: &oauth.Session{}}},
		{name: "vk without tokens", session: &vkid.Session{}},
		{name: "session without tokens", session: sessionWithoutTokens{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			access, refresh, idToken, err := tokensForSucceededIDPIntent(tt.session, crypto.CreateMockAuthEncryptionAlg(gomock.NewController(t)))
			require.NoError(t, err)
			assert.Equal(t, tt.wantAccess, access)
			assert.Equal(t, tt.wantRefresh, refresh)
			assert.Equal(t, tt.wantIDToken, idToken)
		})
	}
}
