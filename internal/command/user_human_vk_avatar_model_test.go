package command

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/repository/user"
)

func TestHumanVKAvatarReplay(t *testing.T) {
	ctx := t.Context()
	agg := &user.NewAggregate("user", "org").Aggregate
	manualKey := "users/user/avatar?v=manual"
	firstVKKey := humanVKAvatarKey(agg.ID, []byte("first image"))
	secondVKKey := humanVKAvatarKey(agg.ID, []byte("second image"))
	const provider = "vk-provider"
	created := &user.HumanAddedEvent{BaseEvent: eventstore.BaseEvent{Agg: agg, Seq: 1}}
	manual := user.NewHumanAvatarAddedEvent(ctx, agg, manualKey)
	manual.Seq = 2
	manualAfterImport := user.NewHumanAvatarAddedEvent(ctx, agg, manualKey)
	manualAfterImport.Seq = 3
	remove := user.NewHumanAvatarRemovedEvent(ctx, agg, manualKey)
	remove.Seq = 3

	imported := func(seq, expected uint64, key, provider string) eventstore.Event {
		command := user.NewHumanVKAvatarImportedEvent(ctx, agg, key, provider, expected)
		payload, err := eventstore.EventData(command)
		require.NoError(t, err)
		stored := &eventstore.BaseEvent{Agg: agg, Seq: seq, EventType: command.Type(), Data: payload}
		event, err := eventstore.GenericEventMapper[user.HumanVKAvatarImportedEvent](stored)
		require.NoError(t, err)
		return event
	}

	tests := []struct {
		name   string
		events []eventstore.Event
		want   string
	}{
		{"first import", []eventstore.Event{imported(2, 1, firstVKKey, provider)}, firstVKKey},
		{"same provider refresh", []eventstore.Event{imported(2, 1, firstVKKey, provider), imported(3, 2, secondVKKey, provider)}, secondVKKey},
		{"stale VK refresh", []eventstore.Event{imported(2, 1, firstVKKey, provider), imported(3, 1, secondVKKey, provider)}, firstVKKey},
		{"different provider cannot replace VK", []eventstore.Event{imported(2, 1, firstVKKey, provider), imported(3, 2, secondVKKey, "other")}, firstVKKey},
		{"manual arrives during download", []eventstore.Event{manual, imported(3, 1, firstVKKey, provider)}, manualKey},
		{"manual arrives after import", []eventstore.Event{imported(2, 1, firstVKKey, provider), manualAfterImport}, manualKey},
		{"deletion cancels pending import", []eventstore.Event{manual, remove, imported(4, 1, firstVKKey, provider)}, ""},
		{"deletion clears visible VK", []eventstore.Event{imported(2, 1, firstVKKey, provider), remove, imported(4, 2, secondVKKey, provider)}, ""},
		{"fresh login after deletion", []eventstore.Event{manual, remove, imported(4, 3, firstVKKey, provider)}, firstVKKey},
		{"remote URL not a key", []eventstore.Event{imported(2, 1, "https://cdn.vk.test/image", provider)}, ""},
		{"other user's key rejected", []eventstore.Event{imported(2, 1, humanVKAvatarKey("other", []byte("image")), provider)}, ""},
		{"manual slot not an import key", []eventstore.Event{imported(2, 1, manualKey, provider)}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wm := newHumanAvatarWriteModel(agg.ID, agg.ResourceOwner)
			require.NoError(t, AppendAndReduce(wm, created))
			for _, event := range tc.events {
				require.NoError(t, AppendAndReduce(wm, event))
			}
			require.Equal(t, tc.want, wm.effectiveKey())
		})
	}

	t.Run("refresh requires this provider and enabled policy", func(t *testing.T) {
		wm := newHumanAvatarWriteModel(agg.ID, agg.ResourceOwner)
		require.NoError(t, AppendAndReduce(wm, created))
		seq, allowed := wm.vkImportRevision(provider, false)
		require.True(t, allowed)
		require.NoError(t, AppendAndReduce(wm, imported(2, seq, firstVKKey, provider)))
		_, allowed = wm.vkImportRevision(provider, false)
		require.False(t, allowed)
		_, allowed = wm.vkImportRevision("other", true)
		require.False(t, allowed)
		seq, allowed = wm.vkImportRevision(provider, true)
		require.True(t, allowed)
		require.EqualValues(t, 2, seq)
	})
}
