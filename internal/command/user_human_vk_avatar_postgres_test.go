package command

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	pgxdecimal "github.com/jackc/pgx-shopspring-decimal"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"

	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	eventstoreSQL "github.com/zitadel/zitadel/internal/eventstore/repository/sql"
	eventstoreV3 "github.com/zitadel/zitadel/internal/eventstore/v3"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/idpintent"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/user"
	"github.com/zitadel/zitadel/internal/static"
	assetstore "github.com/zitadel/zitadel/internal/static/database"
)

type avatarTestKeyStorage struct {
	crypto.KeyStorage
	keys crypto.Keys
}

func (s avatarTestKeyStorage) ReadKeys() (crypto.Keys, error) { return s.keys, nil }

func TestVKAvatarDefaultDisabled(t *testing.T) {
	commands := new(Commands)
	require.Nil(t, commands.vkAvatarFetcher)
	commands.ConfigureVKAvatarImport(true)
	require.NotNil(t, commands.vkAvatarFetcher)
	commands.ConfigureVKAvatarImport(false)
	require.Nil(t, commands.vkAvatarFetcher)
}

func TestVKAvatarPersistedSessionPostgres(t *testing.T) {
	if os.Getenv("ZITADEL_VK_AVATAR_POSTGRES_TEST") != "1" {
		t.Skip("requires offline embedded PostgreSQL 16 fixture")
	}
	const instanceID, owner, userID, externalID, providerID = "synthetic-instance", "org", "human", "42", "vk"
	ctx := authz.WithInstanceID(t.Context(), instanceID)
	cfg := embeddedpostgres.DefaultConfig().Version(embeddedpostgres.V16).RuntimePath(t.TempDir())
	dbServer := embeddedpostgres.NewDatabase(cfg)
	require.NoError(t, dbServer.Start())
	t.Cleanup(func() { require.NoError(t, dbServer.Stop()) })
	db, err := sql.Open("pgx", cfg.GetConnectionURL())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = db.ExecContext(ctx, "CREATE SCHEMA eventstore; CREATE SCHEMA system;")
	require.NoError(t, err)
	for _, path := range []string{"cmd/initialise/sql/08_events_table.sql", "cmd/initialise/sql/10_unique_constraints_table.sql", "cmd/setup/28.sql", "cmd/setup/70.sql", "cmd/setup/02.go"} {
		contents, err := os.ReadFile(filepath.Join("../..", path))
		require.NoError(t, err)
		statement := string(contents)
		switch path {
		case "cmd/setup/02.go":
			statement = strings.Split(statement, "`")[1]
		case "cmd/setup/70.sql":
			statement = strings.ReplaceAll(statement, "%s", "INTEGER")
		}
		_, err = db.ExecContext(ctx, statement)
		require.NoError(t, err, path)
	}
	pgxCfg, err := pgx.ParseConfig(cfg.GetConnectionURL())
	require.NoError(t, err)
	registered := stdlib.OpenDB(*pgxCfg, stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
		pgxdecimal.Register(conn.TypeMap())
		return eventstoreV3.RegisterEventstoreTypes(ctx, conn)
	}))
	t.Cleanup(func() { require.NoError(t, registered.Close()) })
	dbClient := &database.DB{DB: registered}
	es := eventstore.NewEventstore(&eventstore.Config{Querier: eventstoreSQL.NewPostgres(dbClient), Pusher: eventstoreV3.NewEventstore(dbClient)})
	store, err := assetstore.NewStorage(registered, nil)
	require.NoError(t, err)
	keyConfig := &crypto.KeyConfig{EncryptionKeyID: "test-key"}
	keyData, err := crypto.NewKey(keyConfig.EncryptionKeyID)
	require.NoError(t, err)
	aes, err := crypto.NewAESCrypto(keyConfig, avatarTestKeyStorage{keys: crypto.Keys{keyData.ID: keyData.Value}})
	require.NoError(t, err)
	commands := &Commands{eventstore: es, static: store, maxIdPIntentLifetime: time.Minute,
		sessionTokenCreator: func(string) (string, string, error) { return "token-id", "session-token", nil },
		idpConfigEncryption: aes,
	}
	agg := &user.NewAggregate(userID, owner).Aggregate
	_, err = es.Push(ctx, user.NewHumanAddedEvent(ctx, agg, "human", "Given", "Family", "", "", language.Und, domain.GenderUnspecified, "", false),
		instance.NewVKIDIDPAddedEvent(ctx, &instance.NewAggregate(instanceID).Aggregate, providerID, "VK", "synthetic-client", nil, nil, idp.Options{IsAutoUpdate: true}))
	require.NoError(t, err)

	photoURL := "https://photos.example.test/image"
	photo := image.NewRGBA(image.Rect(0, 0, 2, 2))
	var encoded bytes.Buffer
	require.NoError(t, png.Encode(&encoded, photo))
	first := bytes.Clone(encoded.Bytes())
	photo.SetRGBA(0, 0, color.RGBA{R: 255, A: 255})
	encoded.Reset()
	require.NoError(t, png.Encode(&encoded, photo))
	second := bytes.Clone(encoded.Bytes())

	type fakeFetch func(context.Context, string) ([]byte, string, error)
	check := func(intentID, tokenSubject string, fetch fakeFetch) (*SessionChanged, error) {
		token, err := aes.EncryptToken(tokenSubject)
		require.NoError(t, err)
		commands.vkAvatarFetcher = vkAvatarFetcher(fetch)
		intent := &idpintent.NewAggregate(intentID, owner).Aggregate
		successURL, err := url.Parse("https://login.test/done")
		require.NoError(t, err)
		_, err = es.Push(ctx, idpintent.NewStartedEvent(ctx, intent, successURL, successURL, providerID, "", nil),
			idpintent.NewSucceededEvent(ctx, intent, []byte(`{"user_id":"42","avatar":"https://photos.example.test/image"}`), externalID, "vk_42", userID, nil, nil, "", time.Now().Add(time.Minute)))
		require.NoError(t, err)
		wm := NewSessionWriteModel("session-"+intentID, instanceID)
		checks := commands.NewSessionCommands([]SessionCommand{CheckUser(userID, owner, nil), CheckIntent(intentID, token)}, wm)
		checks.Start(ctx, nil)
		return commands.updateSession(ctx, checks, nil, 0)
	}
	key := func() string {
		k, err := commands.HumanAvatarKey(ctx, userID, owner)
		require.NoError(t, err)
		return k
	}
	_, err = check("invalid", "different-user", func(context.Context, string) ([]byte, string, error) {
		t.Fatal("an intent with an invalid token reached the fetcher")
		return nil, "", nil
	})
	require.Error(t, err)
	require.Empty(t, key())

	changed, err := check("disabled", "disabled", nil)
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	require.Empty(t, key())

	changed, err = check("first", "first", func(ctx context.Context, rawURL string) ([]byte, string, error) {
		require.Equal(t, photoURL, rawURL)
		consumed, err := commands.GetIntentWriteModel(ctx, "first", owner)
		require.NoError(t, err)
		require.Equal(t, domain.IDPIntentStateConsumed, consumed.State)
		return first, "image/png", nil
	})
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	firstKey := humanVKAvatarKey(userID, first)
	require.Equal(t, firstKey, key())
	contents, getInfo, err := store.GetObject(ctx, instanceID, owner, firstKey)
	require.NoError(t, err)
	require.Equal(t, first, contents)
	info, err := getInfo()
	require.NoError(t, err)
	require.Equal(t, "image/png", info.ContentType)

	changed, err = check("refresh", "refresh", func(context.Context, string) ([]byte, string, error) {
		return second, "image/png", nil
	})
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	secondKey := humanVKAvatarKey(userID, second)
	require.Equal(t, secondKey, key())
	contents, _, err = store.GetObject(ctx, instanceID, owner, secondKey)
	require.NoError(t, err)
	require.Equal(t, second, contents)

	changed, err = check("failure", "failure", func(context.Context, string) ([]byte, string, error) {
		return nil, "", errors.New("synthetic fetch failure")
	})
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	require.Equal(t, secondKey, key())

	changed, err = check("remove", "remove", func(context.Context, string) ([]byte, string, error) {
		_, err := commands.RemoveHumanAvatar(ctx, owner, userID)
		require.NoError(t, err)
		return first, "image/png", nil
	})
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	require.Empty(t, key())

	changed, err = check("manual", "manual", func(context.Context, string) ([]byte, string, error) {
		_, err := commands.AddHumanAvatar(ctx, owner, userID, &AssetUpload{
			ResourceOwner: owner, ObjectName: domain.GetHumanAvatarAssetPath(userID), ContentType: "image/png",
			ObjectType: static.ObjectTypeUserAvatar, File: bytes.NewReader(first), Size: int64(len(first)),
		})
		require.NoError(t, err)
		return second, "image/png", nil
	})
	require.NoError(t, err)
	require.Equal(t, "session-token", changed.NewToken)
	require.True(t, strings.HasPrefix(key(), domain.GetHumanAvatarAssetPath(userID)+"?v="))
}
