package login

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/text/language"

	v3_domain "github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/internal/api/authz"
	http_utils "github.com/zitadel/zitadel/internal/api/http"
	http_mw "github.com/zitadel/zitadel/internal/api/http/middleware"
	auth_repository "github.com/zitadel/zitadel/internal/auth/repository"
	"github.com/zitadel/zitadel/internal/cache/connector"
	sd "github.com/zitadel/zitadel/internal/config/systemdefaults"
	"github.com/zitadel/zitadel/internal/crypto"
	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/form"
	"github.com/zitadel/zitadel/internal/i18n"
	"github.com/zitadel/zitadel/internal/query"
	"github.com/zitadel/zitadel/internal/query/projection"
	es_v4 "github.com/zitadel/zitadel/internal/v2/eventstore"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// Test environment of the sign-in with the fork identity providers. It runs the real handlers of the login UI
// with the real user agent middleware, renderer, queries and providers. Only the database, the auth request
// repository and the identity providers are fakes. No network is used.

const (
	extInstanceID = "instance-1"
	extOrgID      = "org-1"
	extIDPID      = "idp-1"

	extAuthReqID      = "281474976710001"
	extOtherAuthReqID = "281474976710002"

	// extAgent is the user agent which owns the auth requests, extForeignAgent is another browser.
	extAgent        = "agent-A"
	extForeignAgent = "agent-B"

	extVictimLoginName = "victim@example.com"
	extDeviceID        = "device-4f7a1c"

	// values which must never appear in a response or log
	extSecretClient       = "SECRET-yandex-client-secret-7f3a"
	extSecretServiceToken = "SECRET-vk-service-token-91bc"
	extSecretOAuthClient  = "SECRET-oauth-client-secret-55aa"
	extSecretCode         = "SECRET-authorization-code-2d6e"
	extSecretAccessToken  = "SECRET-access-token-c0de"
	extSecretRefreshToken = "SECRET-refresh-token-aa11"
	extSecretIDToken      = "SECRET-id-token-bb22"
)

// extUserAgentID is an [id.Generator] always returning the same ID.
type extUserAgentID string

func (a extUserAgentID) Next() (string, error) {
	return string(a), nil
}

// extAuthRepo only implements what the sign-in with an external identity provider is expected to use.
// Every other method of the repository panics, as the embedded interface is nil.
// Like the real repository it binds auth requests to their user agent and returns shallow copies.
type extAuthRepo struct {
	auth_repository.Repository

	requests  map[string]*domain.AuthRequest
	nextSteps []domain.NextStep
	calls     []string

	externalUser     *domain.ExternalUser
	externalLoginErr error
}

func (a *extAuthRepo) get(id, userAgentID string) (*domain.AuthRequest, error) {
	request, ok := a.requests[id]
	if !ok {
		return nil, zerrors.ThrowNotFound(nil, "CACHE-d24aD", "Errors.AuthRequest.NotFound")
	}
	if request.AgentID != userAgentID {
		return nil, zerrors.ThrowPermissionDenied(nil, "EVENT-adk13", "Errors.AuthRequest.UserAgentNotCorresponding")
	}
	return request, nil
}

func (a *extAuthRepo) AuthRequestByID(_ context.Context, id, userAgentID string) (*domain.AuthRequest, error) {
	a.calls = append(a.calls, fmt.Sprintf("AuthRequestByID(%s,%s)", id, userAgentID))
	request, err := a.get(id, userAgentID)
	if err != nil {
		return nil, err
	}
	shallow := *request
	shallow.PossibleSteps = a.nextSteps
	return &shallow, nil
}

func (a *extAuthRepo) SelectExternalIDP(_ context.Context, id, idpConfigID, userAgentID string, idpArguments map[string]any) error {
	a.calls = append(a.calls, "SelectExternalIDP")
	request, err := a.get(id, userAgentID)
	if err != nil {
		return err
	}
	request.SelectedIDPConfigID = idpConfigID
	request.SelectedIDPConfigArgs = idpArguments
	return nil
}

func (a *extAuthRepo) CheckExternalUserLogin(_ context.Context, id, userAgentID string, externalUser *domain.ExternalUser, _ *domain.BrowserInfo, _ bool) error {
	a.calls = append(a.calls, "CheckExternalUserLogin")
	if _, err := a.get(id, userAgentID); err != nil {
		return err
	}
	copied := *externalUser
	a.externalUser = &copied
	return a.externalLoginErr
}

// snapshot copies the stored auth requests including the arguments of the identity provider.
func (a *extAuthRepo) snapshot() map[string]domain.AuthRequest {
	snapshot := make(map[string]domain.AuthRequest, len(a.requests))
	for id, request := range a.requests {
		copied := *request
		copied.SelectedIDPConfigArgs = maps.Clone(request.SelectedIDPConfigArgs)
		snapshot[id] = copied
	}
	return snapshot
}

// extSQL is a [driver.Connector] which answers the query for an IdP template with a single row,
// the query for actions with no rows, and fails every other query. It records all statements.
type extSQL struct {
	mu         sync.Mutex
	statements []string
	// idpTemplate maps the columns (without the name of the main table) to their values; missing columns are NULL.
	idpTemplate map[string]driver.Value
}

func (s *extSQL) Connect(context.Context) (driver.Conn, error) { return extSQLConn{s}, nil }
func (s *extSQL) Driver() driver.Driver                        { return nil }

func (s *extSQL) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statements = nil
}

// ran reports whether any recorded statement contains part.
func (s *extSQL) ran(part string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.statements, func(statement string) bool {
		return strings.Contains(statement, part)
	})
}

type extSQLConn struct{ db *extSQL }

func (extSQLConn) Prepare(string) (driver.Stmt, error)      { return nil, errors.New("not supported") }
func (extSQLConn) Close() error                             { return nil }
func (extSQLConn) Begin() (driver.Tx, error)                { return nil, errors.New("not supported") }
func (extSQLConn) CheckNamedValue(*driver.NamedValue) error { return nil }

func (c extSQLConn) QueryContext(_ context.Context, statement string, _ []driver.NamedValue) (driver.Rows, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	c.db.statements = append(c.db.statements, statement)

	switch {
	case strings.Contains(statement, "FROM "+projection.IDPTemplateTable+" "):
		selected, _, _ := strings.Cut(strings.TrimPrefix(statement, "SELECT "), " FROM ")
		columns := strings.Split(selected, ", ")
		values := make([]driver.Value, len(columns))
		for i, column := range columns {
			values[i] = c.db.idpTemplate[strings.TrimPrefix(column, projection.IDPTemplateTable)]
		}
		return &extSQLRows{columns: columns, rows: [][]driver.Value{values}}, nil
	case strings.Contains(statement, extSQLActions):
		return &extSQLRows{}, nil
	default:
		return nil, errors.New("query not supported by the test database")
	}
}

type extSQLRows struct {
	columns []string
	rows    [][]driver.Value
}

func (r *extSQLRows) Columns() []string { return r.columns }
func (r *extSQLRows) Close() error      { return nil }
func (r *extSQLRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// extSQLActions is part of the statement loading the actions of a flow.
const extSQLActions = "FROM projections.flow_triggers"

type extNoEvents struct{}

func (extNoEvents) Health(context.Context) error { return nil }
func (extNoEvents) Query(context.Context, *es_v4.Query) (int, error) {
	return 0, errors.New("no eventstore in tests")
}

var (
	extQueriesOnce sync.Once
	extQueries     *query.Queries
	extQueriesSQL  = new(extSQL)
	extQueriesErr  error
)

// newExtQueries returns [query.Queries] reading from the returned fake database.
// They are only created once, as creating them sets up global projections.
func newExtQueries(t *testing.T) (*query.Queries, *extSQL) {
	t.Helper()
	extQueriesOnce.Do(func() {
		var poolConfig *pgxpool.Config
		// the pool is only read for its size, it never connects
		poolConfig, extQueriesErr = pgxpool.ParseConfig("postgres://test@127.0.0.1:1/test?pool_max_conns=10")
		if extQueriesErr != nil {
			return
		}
		var pool *pgxpool.Pool
		pool, extQueriesErr = pgxpool.NewWithConfig(context.Background(), poolConfig)
		if extQueriesErr != nil {
			return
		}
		client := &database.DB{DB: sql.OpenDB(extQueriesSQL)}
		extQueries, extQueriesErr = query.StartQueries(
			context.Background(),
			eventstore.NewEventstore(&eventstore.Config{}),
			extNoEvents{},
			client,
			&database.DB{DB: client.DB, Pool: pool},
			connector.Connectors{},
			projection.Config{},
			sd.SystemDefaults{},
			nil, nil, nil, nil, nil, nil, nil,
			nil,
			nil,
			func(*query.Queries) domain.PermissionCheck { return nil },
			0,
			nil,
			false,
			nil,
		)
	})
	require.NoError(t, extQueriesErr)
	extQueriesSQL.reset()
	extQueriesSQL.idpTemplate = nil
	return extQueries, extQueriesSQL
}

type extIDPRequest struct {
	method        string
	url           string
	form          url.Values
	authorization string
}

// extIDPs are the fake endpoints of the identity providers, used as transport of the HTTP client.
type extIDPs struct {
	requests []extIDPRequest
	// failToken and failUserInfo return error responses which repeat all secrets of the request and response.
	failToken    bool
	failUserInfo bool
}

func (i *extIDPs) RoundTrip(req *http.Request) (*http.Response, error) {
	var form url.Values
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if form, err = url.ParseQuery(string(body)); err != nil {
			return nil, err
		}
	}
	endpoint := req.URL.Host + req.URL.Path
	i.requests = append(i.requests, extIDPRequest{
		method:        req.Method,
		url:           endpoint,
		form:          form,
		authorization: req.Header.Get("Authorization"),
	})
	echo := strings.Join([]string{
		extSecretClient, extSecretServiceToken, extSecretOAuthClient, extSecretCode, extSecretAccessToken,
		extSecretRefreshToken, extSecretIDToken, form.Get("code_verifier"), req.Header.Get("Authorization"),
	}, " ")

	switch endpoint {
	case "id.vk.ru/oauth2/auth", "oauth.yandex.com/token", "oauth.example.com/token":
		if i.failToken {
			return extJSONResponse(http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": echo})
		}
		token := map[string]any{
			"access_token":  extSecretAccessToken,
			"refresh_token": extSecretRefreshToken,
			"id_token":      extSecretIDToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		}
		if state := form.Get("state"); state != "" {
			token["state"] = state
		}
		return extJSONResponse(http.StatusOK, token)
	case "id.vk.ru/oauth2/user_info", "login.yandex.ru/info", "api.example.com/user":
		if i.failUserInfo {
			return extJSONResponse(http.StatusUnauthorized, map[string]any{"error": "invalid_token", "error_description": echo})
		}
		switch endpoint {
		case "id.vk.ru/oauth2/user_info":
			return extJSONResponse(http.StatusOK, map[string]any{"user": map[string]any{
				"user_id": "vk-user-1", "first_name": "Vera", "last_name": "K", "email": extVictimLoginName, "verified": true,
			}})
		case "login.yandex.ru/info":
			return extJSONResponse(http.StatusOK, map[string]any{
				"id": "yandex-user-1", "login": "yuri", "default_email": "yuri@yandex.ru",
			})
		default:
			return extJSONResponse(http.StatusOK, map[string]any{"sub": "oauth-user-1"})
		}
	default:
		return nil, fmt.Errorf("unexpected request to %s", endpoint)
	}
}

func extJSONResponse(status int, body any) (*http.Response, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(encoded)),
	}, nil
}

// extCryptoValue is "encrypted" by the mock algorithm of [crypto.CreateMockEncryptionAlg].
func extCryptoValue(value string) *crypto.CryptoValue {
	return &crypto.CryptoValue{CryptoType: crypto.TypeEncryption, Algorithm: "enc", KeyID: "id", Crypted: []byte(value)}
}

func extTemplateRow(t *testing.T, idpType domain.IDPType) map[string]driver.Value {
	t.Helper()
	asJSON := func(value any) []byte {
		encoded, err := json.Marshal(value)
		require.NoError(t, err)
		return encoded
	}
	now := time.Now()
	row := map[string]driver.Value{
		".id":                    extIDPID,
		".resource_owner":        extInstanceID,
		".creation_date":         now,
		".change_date":           now,
		".sequence":              int64(1),
		".state":                 int64(domain.IDPStateActive),
		".type":                  int64(idpType),
		".owner_type":            int64(domain.IdentityProviderTypeSystem),
		".is_creation_allowed":   true,
		".is_linking_allowed":    true,
		".is_auto_creation":      false,
		".is_auto_update":        false,
		".auto_linking":          int64(domain.AutoLinkingOptionEmail),
		".assume_email_verified": false,
	}
	switch idpType {
	case domain.IDPTypeYandex:
		row["_ext.config"] = asJSON(v3_domain.Yandex{ClientID: "yandex-client", ClientSecret: extCryptoValue(extSecretClient)})
	case domain.IDPTypeVKID:
		row["_ext.config"] = asJSON(v3_domain.VKID{ClientID: "vk-client", ServiceToken: extCryptoValue(extSecretServiceToken), Scopes: []string{"email"}})
	case domain.IDPTypeOAuth:
		row["_oauth2.idp_id"] = extIDPID
		row["_oauth2.client_id"] = "oauth-client"
		row["_oauth2.client_secret"] = asJSON(extCryptoValue(extSecretOAuthClient))
		row["_oauth2.authorization_endpoint"] = "https://oauth.example.com/authorize"
		row["_oauth2.token_endpoint"] = "https://oauth.example.com/token"
		row["_oauth2.user_endpoint"] = "https://api.example.com/user"
		row["_oauth2.id_attribute"] = "sub"
		row["_oauth2.use_pkce"] = true
	}
	return row
}

func extNewAuthRequest(id string) *domain.AuthRequest {
	return &domain.AuthRequest{
		ID:      id,
		AgentID: extAgent,
		Request: &domain.AuthRequestOIDC{},
		// avoid queries which are irrelevant for these tests
		RequestedOrgID:         extOrgID,
		RequestedPrimaryDomain: "example.com",
		LoginPolicy:            &domain.LoginPolicy{AllowUsernamePassword: true, AllowExternalIDP: true},
	}
}

type extEnv struct {
	t     *testing.T
	login *Login
	repo  *extAuthRepo
	idps  *extIDPs
	db    *extSQL
}

// newExtEnv creates an environment with two auth requests and an identity provider of the passed type.
func newExtEnv(t *testing.T, idpType domain.IDPType) *extEnv {
	t.Helper()
	i18n.MustLoadSupportedLanguagesFromDir()
	queries, db := newExtQueries(t)
	db.idpTemplate = extTemplateRow(t, idpType)
	repo := &extAuthRepo{
		requests: map[string]*domain.AuthRequest{
			extAuthReqID:      extNewAuthRequest(extAuthReqID),
			extOtherAuthReqID: extNewAuthRequest(extOtherAuthReqID),
		},
		// the second factor is still missing after the external login
		nextSteps: []domain.NextStep{&domain.MFAVerificationStep{MFAProviders: []domain.MFAType{domain.MFATypeTOTP}}},
	}
	idps := new(extIDPs)
	return &extEnv{
		t: t,
		login: &Login{
			renderer:     CreateRenderer(HandlerPrefix, nil, "zitadel.login.lang"),
			parser:       form.NewParser(),
			authRepo:     repo,
			query:        queries,
			idpConfigAlg: crypto.CreateMockEncryptionAlg(gomock.NewController(t)),
			httpClient:   &http.Client{Transport: idps},
		},
		repo: repo,
		idps: idps,
		db:   db,
	}
}

// useIDP changes the type of the identity provider returned by the database.
func (e *extEnv) useIDP(idpType domain.IDPType) {
	e.db.idpTemplate = extTemplateRow(e.t, idpType)
}

// extContext is the context of a request to the instance, as set by the interceptors of the login UI.
func extContext() context.Context {
	return http_utils.WithDomainContext(
		authz.NewMockContext(extInstanceID, extOrgID, "", authz.WithMockDefaultLanguage(language.English)),
		&http_utils.DomainCtx{InstanceHost: "auth.example.com", Protocol: "https"},
	)
}

// extRequest is a GET request of an English speaking browser.
func extRequest(target string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.Header.Set("Accept-Language", "en")
	return request.WithContext(extContext())
}

// serve calls the handler as the browser with the passed user agent.
func (e *extEnv) serve(handler http.HandlerFunc, userAgentID, target string) *httptest.ResponseRecorder {
	e.t.Helper()
	userAgentCookie, err := http_mw.NewUserAgentHandler(
		&http_mw.UserAgentCookieConfig{Name: "zitadel.useragent", MaxAge: time.Hour},
		[]byte("0123456789abcdef0123456789abcdef"),
		extUserAgentID(userAgentID),
		true,
	)
	require.NoError(e.t, err)
	response := httptest.NewRecorder()
	userAgentCookie(handler).ServeHTTP(response, extRequest(target))
	return response
}

// start selects the identity provider for the auth request and returns the redirect to its authorization page.
func (e *extEnv) start(authReqID string) (*httptest.ResponseRecorder, *url.URL) {
	e.t.Helper()
	response := e.serve(e.login.handleExternalLogin, extAgent,
		HandlerPrefix+EndpointExternalLogin+"?"+url.Values{
			QueryAuthRequestID: {authReqID},
			queryIDPConfigID:   {extIDPID},
		}.Encode(),
	)
	require.Equal(e.t, http.StatusFound, response.Code, response.Body.String())
	location, err := url.Parse(response.Header().Get("Location"))
	require.NoError(e.t, err)
	return response, location
}

func (e *extEnv) callback(userAgentID, rawQuery string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.serve(e.login.handleExternalLoginCallback, userAgentID,
		HandlerPrefix+EndpointExternalLoginCallback+"?"+rawQuery)
}

// resetRecords forgets everything recorded so far.
func (e *extEnv) resetRecords() {
	e.repo.calls = nil
	e.idps.requests = nil
	e.db.reset()
}

// extValidCallback is the query of a successful callback.
func extValidCallback(state string) string {
	return url.Values{"state": {state}, "code": {extSecretCode}, "device_id": {extDeviceID}}.Encode()
}

// assertSignedIn asserts that the user was retrieved from the identity provider and checked,
// and that the next step demanded by the auth request is rendered.
func (e *extEnv) assertSignedIn(response *httptest.ResponseRecorder, externalUserID string) {
	e.t.Helper()
	require.NotNil(e.t, e.repo.externalUser, response.Body.String())
	assert.Equal(e.t, externalUserID, e.repo.externalUser.ExternalUserID)
	assert.Equal(e.t, extIDPID, e.repo.externalUser.IDPConfigID)
	// every other method of the repository, e.g. linking a user or saving an auth code, would have panicked
	assert.Equal(e.t, []string{
		"AuthRequestByID(" + extAuthReqID + "," + extAgent + ")",
		"SelectExternalIDP",
		"CheckExternalUserLogin",
		"AuthRequestByID(" + extAuthReqID + "," + extAgent + ")",
		"AuthRequestByID(" + extAuthReqID + "," + extAgent + ")",
	}, e.repo.calls)
	assert.True(e.t, e.db.ran(extSQLActions), "post authentication actions must run")
	assert.Equal(e.t, http.StatusOK, response.Code)
	assert.Empty(e.t, response.Header().Get("Location"), "the second factor must not be skipped")
	assert.Contains(e.t, response.Body.String(), `action="`+HandlerPrefix+EndpointMFAVerify+`"`)
}

type extLogBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *extLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *extLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

// captureExtLogs captures everything logged with slog and the deprecated logging package on all levels.
func captureExtLogs(t *testing.T) *extLogBuffer {
	t.Helper()
	logs := new(extLogBuffer)

	previousSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	logger := logrus.StandardLogger()
	previousOutput, previousLevel := logger.Out, logger.GetLevel()
	logger.SetOutput(logs)
	logger.SetLevel(logrus.TraceLevel)

	t.Cleanup(func() {
		slog.SetDefault(previousSlog)
		logger.SetOutput(previousOutput)
		logger.SetLevel(previousLevel)
	})
	return logs
}

// assertNoExtSecrets asserts that text contains none of the secrets, neither plain nor encoded.
func assertNoExtSecrets(t *testing.T, where, text string, additional ...string) {
	t.Helper()
	secrets := append([]string{
		extSecretClient, extSecretServiceToken, extSecretOAuthClient, extSecretCode,
		extSecretAccessToken, extSecretRefreshToken, extSecretIDToken,
	}, additional...)
	for _, secret := range secrets {
		require.NotEmpty(t, secret)
		for _, variant := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret))} {
			assert.NotContains(t, text, variant, "%s contains a secret", where)
		}
	}
}
