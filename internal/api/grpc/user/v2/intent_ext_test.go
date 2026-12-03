package user

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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
	"github.com/zitadel/zitadel/internal/idp/providers/vkid"
	"github.com/zitadel/zitadel/internal/idp/providers/yandex"
	repo_idp "github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/repository/idpintent"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/pkg/grpc/user/v2"
)

const (
	extInstanceID = "instance1"
	extIDPID      = "idp1"
	extIntentID   = "297346512345678901"

	extSecret       = "SECRETidpcredential"
	extAccessToken  = "SECRETaccesstoken"
	extVerifier     = "SECRETcodeverifier"
	extStateHash    = "SECRETstatehash"
	extIntentSecret = "enc:" + extIntentID
)

func TestServer_RetrieveIdentityProviderIntent_extProviders(t *testing.T) {
	yandexUser := &yandex.User{ID: "1000034426", Login: "ivan", DefaultEmail: "ivan@yandex.ru", FirstName: "Ivan", LastName: "Petrov", DisplayName: "ivan.petrov"}
	vkUser := &vkid.User{UserID: "4242", FirstName: "Ivan", LastName: "Petrov", Email: "ivan@example.com", Verified: json.RawMessage("true")}

	tests := []struct {
		name         string
		added        func(ctx context.Context, secret *crypto.CryptoValue, options repo_idp.Options) eventstore.Command
		options      repo_idp.Options
		user         any
		wantUsername string
		wantEmail    string
		wantName     string
		wantVerified bool
	}{
		{
			name:         "yandex, email is verified",
			added:        yandexAddedEvent,
			user:         yandexUser,
			wantUsername: "ivan",
			wantEmail:    "ivan@yandex.ru",
			wantName:     "ivan.petrov",
			wantVerified: true,
		},
		{
			name:         "vk, email is not verified",
			added:        vkAddedEvent,
			user:         vkUser,
			wantUsername: "ivan@example.com",
			wantEmail:    "ivan@example.com",
			wantName:     "Ivan Petrov",
		},
		{
			name:         "vk, email assumed to be verified",
			added:        vkAddedEvent,
			options:      repo_idp.Options{AssumeEmailVerified: true},
			user:         vkUser,
			wantUsername: "ivan@example.com",
			wantEmail:    "ivan@example.com",
			wantName:     "Ivan Petrov",
			wantVerified: true,
		},
		{
			name:         "vk, numeric user without email",
			added:        vkAddedEvent,
			user:         json.RawMessage(`{"user_id":4242,"first_name":"Ivan","last_name":"Petrov"}`),
			wantUsername: "vk_4242",
			wantName:     "Ivan Petrov",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newIntentFixture(t)
			idpUser, err := json.Marshal(tt.user)
			require.NoError(t, err)
			accessToken, err := crypto.Encrypt([]byte(extAccessToken), f.alg)
			require.NoError(t, err)
			secret, err := crypto.Encrypt([]byte(extSecret), f.alg)
			require.NoError(t, err)
			idpAdded := tt.added(f.ctx, secret, tt.options)

			successURL, err := url.Parse("https://login.example.com/success")
			require.NoError(t, err)
			// the intent
			f.repo.ExpectFilterEvents(
				repoEvent(t, idpintent.NewStartedEvent(f.ctx, extIntentAggregate(), successURL, successURL, extIDPID, "",
					map[string]any{"codeVerifier": extVerifier, vkid.StateHashParam: extStateHash})),
				repoEvent(t, idpintent.NewSucceededEvent(f.ctx, extIntentAggregate(), idpUser, "external-id", "external-name", "",
					accessToken, nil, "", time.Now().Add(time.Hour))),
			)
			// type and settings of the identity provider
			f.repo.ExpectFilterEvents(repoEvent(t, idpAdded))
			f.repo.ExpectFilterEvents(repoEvent(t, idpAdded))

			resp, err := f.server.RetrieveIdentityProviderIntent(f.ctx, connect.NewRequest(&user.RetrieveIdentityProviderIntentRequest{
				IdpIntentId:    extIntentID,
				IdpIntentToken: extIntentSecret,
			}))
			require.NoError(t, err)

			human := resp.Msg.GetCreateUser().GetHuman()
			assert.Equal(t, tt.wantUsername, resp.Msg.GetCreateUser().GetUsername())
			assert.Equal(t, "Ivan", human.GetProfile().GetGivenName())
			assert.Equal(t, "Petrov", human.GetProfile().GetFamilyName())
			assert.Equal(t, tt.wantName, human.GetProfile().GetDisplayName())
			assert.Equal(t, tt.wantEmail, human.GetEmail().GetEmail())
			assert.Equal(t, tt.wantVerified, human.GetEmail().GetIsVerified())
			_, sendsCode := human.GetEmail().GetVerification().(*user.SetHumanEmail_SendCode)
			assert.Equal(t, !tt.wantVerified, sendsCode)
			require.Len(t, human.GetIdpLinks(), 1)
			assert.Equal(t, extIDPID, human.GetIdpLinks()[0].GetIdpId())
			assert.Equal(t, tt.wantUsername, human.GetIdpLinks()[0].GetUserName())
			assert.Equal(t, tt.wantVerified, resp.Msg.GetAddHumanUser().GetEmail().GetIsVerified()) //nolint:staticcheck

			// The holder of the intent token receives the tokens of the user, as with every OAuth 2.0 provider.
			// Nothing else of the flow or of the provider settings is part of the response.
			assert.Equal(t, extAccessToken, resp.Msg.GetIdpInformation().GetOauth().GetAccessToken())
			withoutTokens, ok := proto.Clone(resp.Msg).(*user.RetrieveIdentityProviderIntentResponse)
			require.True(t, ok)
			withoutTokens.GetIdpInformation().Access = nil
			assertMessageWithout(t, withoutTokens, extSecret, extAccessToken, extVerifier, extStateHash)
			assertMessageWithout(t, resp.Msg, extSecret, extVerifier, extStateHash)
		})
	}
}

func TestServer_RetrieveIdentityProviderIntent_vkProfile(t *testing.T) {
	const avatar = "https://cdn.example.com/avatar.jpg"
	const vkClaims = `"birthday":"29.02.2000","sex":"2","avatar":"` + avatar + `"`
	wantMetadata := []*user.Metadata{
		{Key: "vkid.birthdate", Value: []byte("2000-02-29")},
		{Key: "vkid.avatar_url", Value: []byte(avatar)},
	}
	male := user.Gender_GENDER_MALE
	for _, tt := range []struct {
		name, linkedUser, payload string
		added                     func(context.Context, *crypto.CryptoValue, repo_idp.Options) eventstore.Command
		gender                    *user.Gender
		metadata                  []*user.Metadata
	}{
		{name: "new VK user", payload: `{"user_id":"42","last_name":"Surname",` + vkClaims + `}`, added: vkAddedEvent, gender: &male, metadata: wantMetadata},
		{name: "existing VK user", linkedUser: "linked", payload: `{"user_id":"42","last_name":"Surname",` + vkClaims + `}`, added: vkAddedEvent, gender: &male, metadata: wantMetadata},
		{name: "partial VK claims do not clear saved fields", linkedUser: "linked", payload: `{"user_id":"42","birthday":"29.02","sex":0,"avatar":{}}`, added: vkAddedEvent},
		{name: "similarly named Yandex claims do not sync", linkedUser: "linked", payload: `{"id":"42","last_name":"Surname",` + vkClaims + `}`, added: yandexAddedEvent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newIntentFixture(t)
			secret, err := crypto.Encrypt([]byte(extSecret), f.alg)
			require.NoError(t, err)
			provider := tt.added(f.ctx, secret, repo_idp.Options{AssumeEmailVerified: true})
			successURL, err := url.Parse("https://login.example.com/success")
			require.NoError(t, err)
			f.repo.ExpectFilterEvents(
				repoEvent(t, idpintent.NewStartedEvent(f.ctx, extIntentAggregate(), successURL, successURL, extIDPID, "", nil)),
				repoEvent(t, idpintent.NewSucceededEvent(f.ctx, extIntentAggregate(), []byte(tt.payload), "42", "external", tt.linkedUser, nil, nil, "", time.Now().Add(time.Hour))),
			)
			f.repo.ExpectFilterEvents(repoEvent(t, provider))
			f.repo.ExpectFilterEvents(repoEvent(t, provider))

			resp, err := f.server.RetrieveIdentityProviderIntent(f.ctx, connect.NewRequest(&user.RetrieveIdentityProviderIntentRequest{
				IdpIntentId: extIntentID, IdpIntentToken: extIntentSecret,
			}))
			require.NoError(t, err)
			if tt.linkedUser == "" {
				create := resp.Msg.GetCreateUser()
				require.NotNil(t, create)
				require.Equal(t, "Surname", create.GetHuman().GetProfile().GetFamilyName())
				require.Equal(t, user.Gender_GENDER_MALE, create.GetHuman().GetProfile().GetGender())
				require.Equal(t, tt.metadata, create.GetMetadata())
				return
			}
			update := resp.Msg.GetUpdateUser()
			require.NotNil(t, update)
			require.Equal(t, tt.linkedUser, update.GetUserId())
			profile := update.GetHuman().GetProfile()
			if tt.name == "partial VK claims do not clear saved fields" {
				require.Nil(t, profile.FamilyName)
			} else {
				require.Equal(t, "Surname", profile.GetFamilyName())
			}
			require.Equal(t, tt.gender, profile.Gender)
			require.Equal(t, tt.metadata, update.GetMetadata())
		})
	}
}

func TestServer_StartIdentityProviderIntent_extProviders(t *testing.T) {
	tests := []struct {
		name      string
		added     func(ctx context.Context, secret *crypto.CryptoValue, options repo_idp.Options) eventstore.Command
		wantHost  string
		wantState func(t *testing.T, state string, params map[string]any)
	}{
		{
			name:     "vk",
			added:    vkAddedEvent,
			wantHost: "id.vk.ru",
			wantState: func(t *testing.T, state string, params map[string]any) {
				assert.Regexp(t, `^[0-9]+-[0-9a-f]{32}$`, state)
				assert.NotEmpty(t, params[vkid.StateHashParam])
				for _, value := range params {
					assert.NotEqual(t, state, value, "only the hash of the state is stored")
				}
			},
		},
		{
			name:     "yandex",
			added:    yandexAddedEvent,
			wantHost: "oauth.yandex.ru",
			wantState: func(t *testing.T, state string, params map[string]any) {
				assert.Regexp(t, `^[0-9]+$`, state)
				assert.NotContains(t, params, vkid.StateHashParam)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newIntentFixture(t)
			secret, err := crypto.Encrypt([]byte(extSecret), f.alg)
			require.NoError(t, err)
			idpAdded := tt.added(f.ctx, secret, repo_idp.Options{})
			// provider for the authorization request
			f.repo.ExpectFilterEvents(repoEvent(t, idpAdded))
			f.repo.ExpectFilterEvents(repoEvent(t, idpAdded))
			// new intent and check that the provider exists
			f.repo.ExpectFilterNoEventsNoError()
			f.repo.ExpectFilterEvents(repoEvent(t, idpAdded))
			var started *idpintent.StartedEvent
			f.repo.MockPusher.EXPECT().Push(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ context.Context, _ new_db.QueryExecutor, commands ...eventstore.Command) ([]eventstore.Event, error) {
					require.Len(t, commands, 1)
					var ok bool
					started, ok = commands[0].(*idpintent.StartedEvent)
					require.True(t, ok)
					return []eventstore.Event{repoEvent(t, started)}, nil
				},
			)

			resp, err := f.server.StartIdentityProviderIntent(f.ctx, connect.NewRequest(&user.StartIdentityProviderIntentRequest{
				IdpId: extIDPID,
				Content: &user.StartIdentityProviderIntentRequest_Urls{Urls: &user.RedirectURLs{
					SuccessUrl: "https://login.example.com/success?flowFingerprint=PROOF",
					FailureUrl: "https://login.example.com/failure?flowFingerprint=PROOF",
				}},
			}))
			require.NoError(t, err)

			authURL, err := url.Parse(resp.Msg.GetAuthUrl())
			require.NoError(t, err)
			assert.Equal(t, tt.wantHost, authURL.Host)
			query := authURL.Query()
			assert.Equal(t, "S256", query.Get("code_challenge_method"))
			assert.NotEmpty(t, query.Get("code_challenge"))
			assert.Equal(t, "https://zitadel.example.com/idps/callback", query.Get("redirect_uri"))
			tt.wantState(t, query.Get("state"), started.IDPArguments)
			verifier, _ := started.IDPArguments["codeVerifier"].(string)
			require.NotEmpty(t, verifier)
			assertMessageWithout(t, resp.Msg, extSecret, verifier)
			// the flow proof of the URLs is stored unchanged
			assert.Equal(t, "flowFingerprint=PROOF", started.SuccessURL.RawQuery)
			assert.Equal(t, "flowFingerprint=PROOF", started.FailureURL.RawQuery)
		})
	}
}

func yandexAddedEvent(ctx context.Context, secret *crypto.CryptoValue, options repo_idp.Options) eventstore.Command {
	return instance.NewYandexIDPAddedEvent(ctx, &instance.NewAggregate(extInstanceID).Aggregate, extIDPID, "Yandex", "client", secret, []string{"login:email"}, options)
}

func vkAddedEvent(ctx context.Context, secret *crypto.CryptoValue, options repo_idp.Options) eventstore.Command {
	return instance.NewVKIDIDPAddedEvent(ctx, &instance.NewAggregate(extInstanceID).Aggregate, extIDPID, "VK ID", "client", secret, []string{"email"}, options)
}

// assertMessageWithout checks the JSON representation of the message, which includes all of its fields.
func assertMessageWithout(t *testing.T, message proto.Message, secrets ...string) {
	t.Helper()
	encoded, err := protojson.Marshal(message)
	require.NoError(t, err)
	for _, secret := range secrets {
		assert.NotContains(t, string(encoded), secret)
	}
}

type intentFixture struct {
	ctx    context.Context
	server *Server
	repo   *mock.MockRepository
	alg    crypto.AuthEncryptionAlgorithm
}

func newIntentFixture(t *testing.T) *intentFixture {
	t.Helper()
	repo := mock.NewRepo(t)
	es := eventstore.NewEventstore(&eventstore.Config{Querier: repo.MockQuerier, Pusher: repo.MockPusher})
	if id.GeneratorConfig == nil {
		// the commands create an ID generator, which needs a machine identification
		id.GeneratorConfig = &id.Config{Identification: id.Identification{Hostname: id.Hostname{Enabled: true}}}
	}
	alg := prefixAlgorithm{}
	hasher := crypto.HashConfig{Hasher: crypto.HasherConfig{Algorithm: crypto.HashNameBcrypt, Params: map[string]any{"cost": 4}}}
	commands, err := command.StartCommands(context.Background(), es, connector.Connectors{},
		sd.SystemDefaults{SecretHasher: hasher, PasswordHasher: hasher, MaxIdPIntentLifetime: time.Hour},
		nil, nil, nil, "zitadel.example.com", true, 443,
		alg, nil, nil, nil, nil, nil, nil, nil,
		nil, http.DefaultClient, nil, nil, 0, 0, 0, nil, nil, nil,
	)
	require.NoError(t, err)
	return &intentFixture{
		ctx:  authz.WithInstanceID(context.Background(), extInstanceID),
		repo: repo,
		alg:  alg,
		server: &Server{
			command:     commands,
			idpAlg:      alg,
			idpCallback: func(context.Context) string { return "https://zitadel.example.com/idps/callback" },
			samlRootURL: func(context.Context, string) string { return "" },
		},
	}
}

func extIntentAggregate() *eventstore.Aggregate {
	agg := &idpintent.NewAggregate(extIntentID, extInstanceID).Aggregate
	agg.InstanceID = extInstanceID
	return agg
}

func repoEvent(t *testing.T, cmd eventstore.Command) *repository.Event {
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

// prefixAlgorithm is a reversible stand-in for the encryption of the identity provider secrets.
type prefixAlgorithm struct{}

func (prefixAlgorithm) Algorithm() string          { return "prefix" }
func (prefixAlgorithm) EncryptionKeyID() string    { return "key" }
func (prefixAlgorithm) DecryptionKeyIDs() []string { return []string{"key"} }
func (prefixAlgorithm) Encrypt(value []byte) ([]byte, error) {
	return append([]byte("enc:"), value...), nil
}
func (prefixAlgorithm) Decrypt(value []byte, _ string) ([]byte, error) {
	return value[len("enc:"):], nil
}
func (prefixAlgorithm) DecryptString(value []byte, _ string) (string, error) {
	return string(value[len("enc:"):]), nil
}
func (prefixAlgorithm) EncryptToken(token string) (string, error) { return "enc:" + token, nil }
func (prefixAlgorithm) DecryptToken(token string) (string, error) {
	return strings.TrimPrefix(token, "enc:"), nil
}
func (prefixAlgorithm) LegacyTokenEnabled() bool { return false }
