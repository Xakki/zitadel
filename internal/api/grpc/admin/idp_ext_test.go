package admin

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	new_db "github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/internal/api/authz"
	"github.com/zitadel/zitadel/internal/cache/connector"
	"github.com/zitadel/zitadel/internal/command"
	sd "github.com/zitadel/zitadel/internal/config/systemdefaults"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/repository"
	"github.com/zitadel/zitadel/internal/eventstore/repository/mock"
	"github.com/zitadel/zitadel/internal/id"
	repo_idp "github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
	"github.com/zitadel/zitadel/internal/zerrors"
	admin_pb "github.com/zitadel/zitadel/pkg/grpc/admin"
	"github.com/zitadel/zitadel/pkg/grpc/extidp/v1"
	idp_pb "github.com/zitadel/zitadel/pkg/grpc/idp"
)

// The commands do not check permissions, so the RPCs of the fork providers
// must be protected exactly like the ones of the Google provider.
func Test_extProviderRPCPermissions(t *testing.T) {
	methods := new(Server).AuthMethods()
	for method, upstream := range map[string]string{
		admin_pb.AdminService_AddYandexProvider_FullMethodName:           admin_pb.AdminService_AddGoogleProvider_FullMethodName,
		admin_pb.AdminService_UpdateYandexProvider_FullMethodName:        admin_pb.AdminService_UpdateGoogleProvider_FullMethodName,
		admin_pb.AdminService_AddVKIDProvider_FullMethodName:             admin_pb.AdminService_AddGoogleProvider_FullMethodName,
		admin_pb.AdminService_UpdateVKIDProvider_FullMethodName:          admin_pb.AdminService_UpdateGoogleProvider_FullMethodName,
		admin_pb.AdminService_MigrateGenericOAuthProvider_FullMethodName: admin_pb.AdminService_MigrateGenericOIDCProvider_FullMethodName,
	} {
		option, ok := methods[method]
		require.True(t, ok, "%s must require authorization", method)
		assert.Equal(t, methods[upstream], option, method)
		assert.Equal(t, authz.Option{Permission: "iam.idp.write"}, option, method)
	}
}

func extGenericOAuthAdded(ctx context.Context) eventstore.Command {
	return instance.NewOAuthIDPAddedEvent(ctx, &instance.NewAggregate("instance1").Aggregate, "idp1", "Yandex", "client",
		&crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "key", Crypted: []byte("stored")},
		"https://oauth.yandex.ru/authorize", "https://oauth.yandex.ru/token", "https://login.yandex.ru/info", "id",
		[]string{"login:email"}, false, repo_idp.Options{IsAutoCreation: true})
}

func TestServer_MigrateGenericOAuthProvider(t *testing.T) {
	ctx := authz.NewMockContext("instance1", "org1", "user1")

	for name, tt := range map[string]struct {
		req        *extidp.MigrateGenericOAuthProviderRequest
		wantName   string
		wantOption bool // auto creation
	}{
		"without template": {
			req:      &extidp.MigrateGenericOAuthProviderRequest{Id: "idp1"},
			wantName: "Yandex", wantOption: true,
		},
		"empty template": {
			req: &extidp.MigrateGenericOAuthProviderRequest{Id: "idp1", Template: &extidp.MigrateGenericOAuthProviderRequest_Yandex{
				Yandex: &extidp.AddYandexProviderRequest{},
			}},
			wantName: "Yandex", wantOption: true,
		},
		"name and options": {
			req: &extidp.MigrateGenericOAuthProviderRequest{Id: "idp1", Template: &extidp.MigrateGenericOAuthProviderRequest_Yandex{
				Yandex: &extidp.AddYandexProviderRequest{Name: "Yandex ID", ProviderOptions: &idp_pb.Options{}},
			}},
			wantName: "Yandex ID",
		},
	} {
		t.Run(name, func(t *testing.T) {
			commands, _, pushed := extMigrationCommands(t, extGenericOAuthAdded(ctx))
			resp, err := (&Server{command: commands}).MigrateGenericOAuthProvider(ctx, tt.req)
			require.NoError(t, err)
			assert.Equal(t, "instance1", resp.GetDetails().GetResourceOwner())

			require.Len(t, *pushed, 1)
			event, ok := (*pushed)[0].(*instance.OAuthIDPMigratedYandexEvent)
			require.True(t, ok, "%T", (*pushed)[0])
			assert.Equal(t, "idp1", event.ID)
			assert.Equal(t, tt.wantName, event.Name)
			assert.Equal(t, "client", event.ClientID)
			assert.Equal(t, []byte("stored"), event.ClientSecret.Crypted)
			assert.Equal(t, []string{"login:email"}, event.Scopes)
			assert.Equal(t, tt.wantOption, event.IsAutoCreation)
		})
	}

	// the admin API only migrates providers of the instance
	t.Run("provider of an organization", func(t *testing.T) {
		orgProvider := org.NewOAuthIDPAddedEvent(ctx, &org.NewAggregate("org1").Aggregate, "idp1", "Yandex", "client", nil,
			"https://oauth.yandex.ru/authorize", "https://oauth.yandex.ru/token", "https://login.yandex.ru/info", "id", nil, false, repo_idp.Options{})
		commands, _, pushed := extMigrationCommands(t, orgProvider)
		resp, err := (&Server{command: commands}).MigrateGenericOAuthProvider(ctx, &extidp.MigrateGenericOAuthProviderRequest{Id: "idp1"})
		assert.Nil(t, resp)
		assert.True(t, zerrors.IsNotFound(err), "got wrong err: %v", err)
		assert.Empty(t, *pushed)
	})
}

// extMigrationCommands are real commands on a mocked event store. The querier only returns the stored
// events which match the query, so the resource owner and the aggregate of a request are effective.
func extMigrationCommands(t *testing.T, stored ...eventstore.Command) (*command.Commands, *mock.MockRepository, *[]eventstore.Command) {
	t.Helper()
	repo := mock.NewRepo(t)
	es := eventstore.NewEventstore(&eventstore.Config{Querier: repo.MockQuerier, Pusher: repo.MockPusher})
	if id.GeneratorConfig == nil {
		// the commands create an ID generator, which needs a machine identification
		id.GeneratorConfig = &id.Config{Identification: id.Identification{Hostname: id.Hostname{Enabled: true}}}
	}
	hasher := crypto.HashConfig{Hasher: crypto.HasherConfig{Algorithm: crypto.HashNameBcrypt, Params: map[string]any{"cost": 4}}}
	commands, err := command.StartCommands(context.Background(), es, connector.Connectors{},
		sd.SystemDefaults{SecretHasher: hasher, PasswordHasher: hasher},
		nil, nil, nil, "zitadel.example.com", true, 443,
		nil, nil, nil, nil, nil, nil, nil, nil,
		nil, http.DefaultClient, nil, nil, 0, 0, 0, nil, nil, nil,
	)
	require.NoError(t, err)

	repo.MockQuerier.EXPECT().FilterToReducer(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, query *eventstore.SearchQueryBuilder, reduce eventstore.Reducer) error {
			for _, event := range query.Matches(stored...) {
				if err := reduce(extStoredEvent(t, event)); err != nil {
					return err
				}
			}
			return nil
		},
	)
	pushed := new([]eventstore.Command)
	repo.MockPusher.EXPECT().Push(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(
		func(_ context.Context, _ new_db.QueryExecutor, commands ...eventstore.Command) ([]eventstore.Event, error) {
			*pushed = append(*pushed, commands...)
			events := make([]eventstore.Event, len(commands))
			for i, event := range commands {
				events[i] = extStoredEvent(t, event)
			}
			return events, nil
		},
	)
	return commands, repo, pushed
}

func extStoredEvent(t *testing.T, cmd eventstore.Command) *repository.Event {
	t.Helper()
	data, err := eventstore.EventData(cmd)
	require.NoError(t, err)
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
	}
}
