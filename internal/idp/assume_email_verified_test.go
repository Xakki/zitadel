package idp_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/zitadel/zitadel/internal/idp"
	"github.com/zitadel/zitadel/internal/idp/providers/oauth"
)

func TestAssumeEmailVerified(t *testing.T) {
	withEmail := oauth.NewUserMapper("id", oauth.WithFieldMapping(&oauth.FieldMapping{Email: []string{"email"}}))
	withEmail.RawInfo = map[string]interface{}{"id": "1", "email": "user@example.com"}
	assert.False(t, withEmail.IsEmailVerified())

	wrapped := idp.AssumeEmailVerified(withEmail)
	assert.True(t, wrapped.IsEmailVerified())
	assert.Equal(t, withEmail.GetEmail(), wrapped.GetEmail())
	assert.Equal(t, "1", wrapped.GetID())
	// wrapping twice is a no-op
	assert.Equal(t, wrapped, idp.AssumeEmailVerified(wrapped))

	withoutEmail := oauth.NewUserMapper("id")
	withoutEmail.RawInfo = map[string]interface{}{"id": "1"}
	assert.False(t, idp.AssumeEmailVerified(withoutEmail).IsEmailVerified())

	assert.Nil(t, idp.AssumeEmailVerified(nil))
}
