package command

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
)

type humanAvatarWriteModel struct {
	eventstore.WriteModel
	isHuman        bool
	avatarSequence uint64
	manualKey      string
	vkKey          string
	vkProviderID   string
}

func newHumanAvatarWriteModel(userID, resourceOwner string) *humanAvatarWriteModel {
	return &humanAvatarWriteModel{WriteModel: eventstore.WriteModel{AggregateID: userID, ResourceOwner: resourceOwner}}
}

func (wm *humanAvatarWriteModel) Query() *eventstore.SearchQueryBuilder {
	return eventstore.NewSearchQueryBuilder(eventstore.ColumnsEvent).
		ResourceOwner(wm.ResourceOwner).
		AddQuery().
		AggregateTypes(user.AggregateType).
		AggregateIDs(wm.AggregateID).
		EventTypes(user.HumanAddedType, user.HumanRegisteredType, user.UserV1AddedType, user.UserV1RegisteredType,
			user.UserRemovedType, user.MachineAddedEventType,
			user.HumanAvatarAddedType, user.HumanAvatarRemovedType, user.HumanVKAvatarImportedType).
		Builder()
}

func (wm *humanAvatarWriteModel) Reduce() error {
	for _, event := range wm.Events {
		switch e := event.(type) {
		case *user.HumanAddedEvent, *user.HumanRegisteredEvent:
			wm.isHuman = true
			wm.resetAvatar(event.Sequence(), "")
		case *user.UserRemovedEvent, *user.MachineAddedEvent:
			wm.isHuman = false
			wm.resetAvatar(event.Sequence(), "")
		case *user.HumanAvatarAddedEvent:
			wm.resetAvatar(e.Sequence(), e.StoreKey)
		case *user.HumanAvatarRemovedEvent:
			wm.resetAvatar(e.Sequence(), "")
		case *user.HumanVKAvatarImportedEvent:
			// Use the avatar revision from before the download; a later manual deletion
			// must not resurrect the photo even though the manual slot is now empty.
			if seq, ok := wm.vkImportRevision(e.ProviderID, true); !ok || seq != e.ExpectedAvatarSequence ||
				!isHumanVKAvatarKey(wm.AggregateID, e.StoreKey) {
				continue
			}
			wm.vkKey = e.StoreKey
			wm.vkProviderID = e.ProviderID
			wm.avatarSequence = e.Sequence()
		}
	}
	return wm.WriteModel.Reduce()
}

func (wm *humanAvatarWriteModel) resetAvatar(sequence uint64, manualKey string) {
	wm.avatarSequence = sequence
	wm.manualKey = manualKey
	wm.vkKey = ""
	wm.vkProviderID = ""
}

func (wm *humanAvatarWriteModel) vkImportRevision(providerID string, allowRefresh bool) (uint64, bool) {
	return wm.avatarSequence, wm.isHuman && wm.manualKey == "" && providerID != "" &&
		(wm.vkKey == "" || (allowRefresh && wm.vkProviderID == providerID))
}

func (wm *humanAvatarWriteModel) effectiveKey() string {
	if !wm.isHuman {
		return ""
	}
	if wm.manualKey != "" {
		return wm.manualKey
	}
	return wm.vkKey
}

func humanVKAvatarPrefix(userID string) string {
	return domain.GetHumanAvatarAssetPath(userID) + "-vk/"
}

func humanVKAvatarKey(userID string, data []byte) string {
	digest := sha256.Sum256(data)
	return humanVKAvatarPrefix(userID) + hex.EncodeToString(digest[:])
}

func isHumanVKAvatarKey(userID, key string) bool {
	digest, ok := strings.CutPrefix(key, humanVKAvatarPrefix(userID))
	if !ok || len(digest) != 2*sha256.Size {
		return false
	}
	for _, c := range digest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
