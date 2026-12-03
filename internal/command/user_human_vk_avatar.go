package command

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/static"
)

type vkAvatarFetcher func(ctx context.Context, rawURL string) ([]byte, string, error)

// ConfigureVKAvatarImport is called before the server starts accepting requests.
func (c *Commands) ConfigureVKAvatarImport(enabled bool) {
	c.vkAvatarFetcher = nil
	if enabled {
		c.vkAvatarFetcher = vkid.NewAvatarDownloader().Fetch
	}
}

func (c *Commands) importSessionVKAvatar(ctx context.Context, checks *SessionCommands) {
	if c.vkAvatarFetcher == nil || checks.intentWriteModel == nil {
		return
	}
	intent := checks.intentWriteModel
	if intent.State != domain.IDPIntentStateSucceeded || time.Now().After(intent.ExpiresAt()) {
		return
	}
	userID, owner := checks.sessionWriteModel.UserID, checks.sessionWriteModel.UserResourceOwner
	if !vkAvatarUserIDAllowed(userID) || owner == "" || userID != checks.intentUserID || owner != checks.intentUserOwner ||
		intent.IDPUserID == "" || (intent.UserID != "" && intent.UserID != userID) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var profile vkid.User
	if json.Unmarshal(intent.IDPUser, &profile) != nil || profile.GetID() != intent.IDPUserID {
		return
	}
	photoURL := profile.ProfileAvatarURL()
	if photoURL == "" {
		return
	}
	provider, err := IDPProviderWriteModel(ctx, c.eventstore.Filter, intent.IDPID)
	if err != nil || provider.IDPType != domain.IDPTypeVKID {
		return
	}
	var vkProvider *VKIDIDPWriteModel
	switch model := provider.model.(type) {
	case *InstanceVKIDIDPWriteModel:
		vkProvider = &model.VKIDIDPWriteModel
	case *OrgVKIDIDPWriteModel:
		vkProvider = &model.VKIDIDPWriteModel
	}
	if vkProvider == nil || vkProvider.State != domain.IDPStateActive {
		return
	}
	c.importVKAvatar(ctx, userID, owner, intent.IDPID, photoURL, vkProvider.IsAutoUpdate)
}

func (c *Commands) importVKAvatar(ctx context.Context, userID, owner, providerID, photoURL string, allowRefresh bool) {
	before, err := c.loadHumanAvatar(ctx, userID, owner)
	if err != nil {
		return
	}
	revision, ok := before.vkImportRevision(providerID, allowRefresh)
	if !ok {
		return
	}
	data, contentType, err := c.vkAvatarFetcher(ctx, photoURL)
	if err != nil || len(data) == 0 {
		return
	}
	key := humanVKAvatarKey(userID, data)
	if key == before.vkKey {
		return
	}
	if _, err = c.static.PutObject(ctx, authz.GetInstance(ctx).InstanceID(), "", owner, key, contentType,
		static.ObjectTypeUserAvatar, bytes.NewReader(data), int64(len(data))); err != nil {
		return
	}
	current, err := c.loadHumanAvatar(ctx, userID, owner)
	if err != nil {
		return
	}
	if currentRevision, ok := current.vkImportRevision(providerID, allowRefresh); !ok || currentRevision != revision {
		return
	}
	// The reader checks the revision again when replaying this event, including writes racing this append.
	_, _ = c.eventstore.Push(ctx, user.NewHumanVKAvatarImportedEvent(ctx, UserAggregateFromWriteModel(&current.WriteModel), key, providerID, revision))
}

func (c *Commands) loadHumanAvatar(ctx context.Context, userID, owner string) (*humanAvatarWriteModel, error) {
	model := newHumanAvatarWriteModel(userID, owner)
	return model, c.eventstore.FilterToQueryReducer(ctx, model)
}

// HumanAvatarKey resolves the current key from the user stream rather than a lagging profile projection.
func (c *Commands) HumanAvatarKey(ctx context.Context, userID, owner string) (string, error) {
	if userID == "" || owner == "" {
		return "", nil
	}
	model, err := c.loadHumanAvatar(ctx, userID, owner)
	if err != nil {
		return "", err
	}
	return model.effectiveKey(), nil
}

// VKAvatarKeyOwner recognizes the reserved local VK asset namespace even if the key is malformed.
func VKAvatarKeyOwner(key string) (userID string, reserved bool) {
	parts := strings.SplitN(key, "/", 4)
	if len(parts) < 3 || parts[0] != domain.UsersAssetPath || parts[2] != "avatar-vk" {
		return "", false
	}
	if !vkAvatarUserIDAllowed(parts[1]) || !isHumanVKAvatarKey(parts[1], key) {
		return "", true
	}
	return parts[1], true
}

func vkAvatarUserIDAllowed(id string) bool {
	return id != "" && id != "." && id != ".." && strings.IndexFunc(id, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '_' || c == '.')
	}) == -1
}
