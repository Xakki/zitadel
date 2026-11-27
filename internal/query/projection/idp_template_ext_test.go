package projection

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
)

const (
	extIDPTemplateInsertStmt = "INSERT INTO projections.idp_templates6_ext (idp_id, instance_id, config) VALUES ($1, $2, $3)"
	extIDPTemplateMergeStmt  = "UPDATE projections.idp_templates6_ext SET config = config || $1::JSONB WHERE (idp_id = $2) AND (instance_id = $3)"
	extIDPTemplateDropStmt   = "UPDATE projections.idp_templates6_ext SET config = config - 'serviceToken' WHERE (idp_id = $1) AND (instance_id = $2)"
	extIDPTemplateSwapStmt   = "UPDATE projections.idp_templates6_ext SET config = (config - 'serviceToken') || $1::JSONB WHERE (idp_id = $2) AND (instance_id = $3)"

	extIDPTemplateTouchStmt  = "UPDATE projections.idp_templates6 SET (change_date, sequence) = ($1, $2) WHERE (id = $3) AND (instance_id = $4)"
	extIDPTemplateRemoveStmt = "DELETE FROM projections.idp_templates6 WHERE (id = $1) AND (instance_id = $2)"

	extIDPTemplateMigrateStmt = "UPDATE projections.idp_templates6 SET (change_date, sequence, name, type, is_creation_allowed, is_linking_allowed, is_auto_creation, is_auto_update, auto_linking, assume_email_verified, icon)" +
		" = ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) WHERE (id = $12) AND (instance_id = $13)"
	extIDPTemplateDropOAuthStmt = "DELETE FROM projections.idp_templates6_oauth2 WHERE (idp_id = $1) AND (instance_id = $2)"

	extSecretEventJSON  = `{"cryptoType": 0, "algorithm": "RSA-265", "keyId": "key-id", "crypted": "c2VjcmV0"}`
	extSecretStoredJSON = `{"CryptoType":0,"Algorithm":"RSA-265","KeyID":"key-id","Crypted":"c2VjcmV0"}`

	extAllOptionsEventJSON = `"isCreationAllowed": true, "isLinkingAllowed": true, "isAutoCreation": true, "isAutoUpdate": true, "autoLinkingOption": 1, "assumeEmailVerified": true`
)

type extReducerTest struct {
	name   string
	event  func(t *testing.T) eventstore.Event
	reduce func(event eventstore.Event) (*handler.Statement, error)
	want   wantReduce
}

func extWant(aggregateType eventstore.AggregateType, executions ...execution) wantReduce {
	return wantReduce{
		aggregateType: aggregateType,
		sequence:      15,
		executer:      &testExecuter{executions: executions},
	}
}

func extAddedExecutions(ownerType domain.IdentityProviderType, idpType domain.IDPType, name string, config string) []execution {
	return []execution{
		{
			expectedStmt: idpTemplateInsertStmt,
			expectedArgs: []interface{}{
				"idp-id",
				anyArg{},
				anyArg{},
				uint64(15),
				"ro-id",
				"instance-id",
				domain.IDPStateActive,
				name,
				ownerType,
				idpType,
				true,
				true,
				true,
				true,
				domain.AutoLinkingOptionUsername,
				true,
			},
		},
		{
			expectedStmt: extIDPTemplateInsertStmt,
			expectedArgs: []interface{}{"idp-id", "instance-id", []byte(config)},
		},
	}
}

// extChangedAllExecutions expects a change of every option, the name and the config.
func extChangedAllExecutions(configStmt, config string) []execution {
	return []execution{
		{
			expectedStmt: "UPDATE projections.idp_templates6 SET (name, is_creation_allowed, is_linking_allowed, is_auto_creation, is_auto_update, auto_linking, assume_email_verified, change_date, sequence)" +
				" = ($1, $2, $3, $4, $5, $6, $7, $8, $9) WHERE (id = $10) AND (instance_id = $11)",
			expectedArgs: []interface{}{
				"new-name",
				true,
				true,
				true,
				true,
				domain.AutoLinkingOptionUsername,
				true,
				anyArg{},
				uint64(15),
				"idp-id",
				"instance-id",
			},
		},
		{
			expectedStmt: configStmt,
			expectedArgs: []interface{}{[]byte(config), "idp-id", "instance-id"},
		},
	}
}

// extMigratedExecutions expects the same ID to become a Yandex ID provider without icon,
// with the row of the generic OAuth sub table replaced by one of the shared sub table.
func extMigratedExecutions(config string) []execution {
	return []execution{
		{
			expectedStmt: extIDPTemplateMigrateStmt,
			expectedArgs: []interface{}{
				anyArg{},
				uint64(15),
				"Yandex",
				domain.IDPTypeYandex,
				true,
				true,
				true,
				true,
				domain.AutoLinkingOptionUsername,
				true,
				nil,
				"idp-id",
				"instance-id",
			},
		},
		{
			expectedStmt: extIDPTemplateDropOAuthStmt,
			expectedArgs: []interface{}{"idp-id", "instance-id"},
		},
		{
			expectedStmt: extIDPTemplateInsertStmt,
			expectedArgs: []interface{}{"idp-id", "instance-id", []byte(config)},
		},
	}
}

func extTouchExecution() execution {
	return execution{
		expectedStmt: extIDPTemplateTouchStmt,
		expectedArgs: []interface{}{anyArg{}, uint64(15), "idp-id", "instance-id"},
	}
}

func TestIDPTemplateProjection_reducesExt(t *testing.T) {
	p := &idpTemplateProjection{}

	yandexAdded := []byte(`{"id": "idp-id", "name": "Yandex", "clientId": "client-id", "clientSecret": ` + extSecretEventJSON + `, "scopes": ["login:email"], ` + extAllOptionsEventJSON + `}`)
	yandexAddedConfig := `{"clientId":"client-id","clientSecret":` + extSecretStoredJSON + `,"scopes":["login:email"]}`
	yandexChanged := []byte(`{"id": "idp-id", "name": "new-name", "clientId": "new-client-id", "clientSecret": ` + extSecretEventJSON + `, "scopes": ["login:info"], ` + extAllOptionsEventJSON + `}`)
	yandexChangedPatch := `{"clientId":"new-client-id","clientSecret":` + extSecretStoredJSON + `,"scopes":["login:info"]}`

	vkidAdded := []byte(`{"id": "idp-id", "name": "VK ID", "clientId": "client-id", "serviceToken": ` + extSecretEventJSON + `, "scopes": ["email"], ` + extAllOptionsEventJSON + `}`)
	vkidAddedConfig := `{"clientId":"client-id","serviceToken":` + extSecretStoredJSON + `,"scopes":["email"]}`
	vkidChanged := []byte(`{"id": "idp-id", "name": "new-name", "clientId": "new-client-id", "serviceToken": ` + extSecretEventJSON + `, "scopes": ["phone"], ` + extAllOptionsEventJSON + `}`)
	vkidChangedPatch := `{"clientId":"new-client-id","serviceToken":` + extSecretStoredJSON + `,"scopes":["phone"]}`

	tests := []extReducerTest{
		// the 8 added and changed events
		{
			name:   "instance yandex added",
			event:  getEvent(testEvent(instance.YandexIDPAddedEventType, instance.AggregateType, yandexAdded), instance.YandexIDPAddedEventMapper),
			reduce: p.reduceYandexIDPAdded,
			want:   extWant("instance", extAddedExecutions(domain.IdentityProviderTypeSystem, domain.IDPTypeYandex, "Yandex", yandexAddedConfig)...),
		},
		{
			name:   "org yandex added",
			event:  getEvent(testEvent(org.YandexIDPAddedEventType, org.AggregateType, yandexAdded), org.YandexIDPAddedEventMapper),
			reduce: p.reduceYandexIDPAdded,
			want:   extWant("org", extAddedExecutions(domain.IdentityProviderTypeOrg, domain.IDPTypeYandex, "Yandex", yandexAddedConfig)...),
		},
		{
			name:   "instance yandex changed",
			event:  getEvent(testEvent(instance.YandexIDPChangedEventType, instance.AggregateType, yandexChanged), instance.YandexIDPChangedEventMapper),
			reduce: p.reduceYandexIDPChanged,
			want:   extWant("instance", extChangedAllExecutions(extIDPTemplateMergeStmt, yandexChangedPatch)...),
		},
		{
			name:   "org yandex changed",
			event:  getEvent(testEvent(org.YandexIDPChangedEventType, org.AggregateType, yandexChanged), org.YandexIDPChangedEventMapper),
			reduce: p.reduceYandexIDPChanged,
			want:   extWant("org", extChangedAllExecutions(extIDPTemplateMergeStmt, yandexChangedPatch)...),
		},
		{
			name:   "instance vkid added",
			event:  getEvent(testEvent(instance.VKIDIDPAddedEventType, instance.AggregateType, vkidAdded), instance.VKIDIDPAddedEventMapper),
			reduce: p.reduceVKIDIDPAdded,
			want:   extWant("instance", extAddedExecutions(domain.IdentityProviderTypeSystem, domain.IDPTypeVKID, "VK ID", vkidAddedConfig)...),
		},
		{
			name:   "org vkid added",
			event:  getEvent(testEvent(org.VKIDIDPAddedEventType, org.AggregateType, vkidAdded), org.VKIDIDPAddedEventMapper),
			reduce: p.reduceVKIDIDPAdded,
			want:   extWant("org", extAddedExecutions(domain.IdentityProviderTypeOrg, domain.IDPTypeVKID, "VK ID", vkidAddedConfig)...),
		},
		{
			name:   "instance vkid changed",
			event:  getEvent(testEvent(instance.VKIDIDPChangedEventType, instance.AggregateType, vkidChanged), instance.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want:   extWant("instance", extChangedAllExecutions(extIDPTemplateMergeStmt, vkidChangedPatch)...),
		},
		{
			name:   "org vkid changed",
			event:  getEvent(testEvent(org.VKIDIDPChangedEventType, org.AggregateType, vkidChanged), org.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want:   extWant("org", extChangedAllExecutions(extIDPTemplateMergeStmt, vkidChangedPatch)...),
		},
		// variants of the added events
		{
			name: "vkid added of a public application stores no service token",
			event: getEvent(testEvent(instance.VKIDIDPAddedEventType, instance.AggregateType,
				[]byte(`{"id": "idp-id", "name": "VK ID", "clientId": "client-id", "scopes": ["email"], `+extAllOptionsEventJSON+`}`),
			), instance.VKIDIDPAddedEventMapper),
			reduce: p.reduceVKIDIDPAdded,
			want:   extWant("instance", extAddedExecutions(domain.IdentityProviderTypeSystem, domain.IDPTypeVKID, "VK ID", `{"clientId":"client-id","scopes":["email"]}`)...),
		},
		{
			name: "yandex added with a legacy ID attribute",
			event: getEvent(testEvent(instance.YandexIDPAddedEventType, instance.AggregateType,
				[]byte(`{"id": "idp-id", "name": "Yandex", "clientId": "client-id", "clientSecret": `+extSecretEventJSON+`, "legacyIdAttribute": "psuid", `+extAllOptionsEventJSON+`}`),
			), instance.YandexIDPAddedEventMapper),
			reduce: p.reduceYandexIDPAdded,
			want:   extWant("instance", extAddedExecutions(domain.IdentityProviderTypeSystem, domain.IDPTypeYandex, "Yandex", `{"clientId":"client-id","clientSecret":`+extSecretStoredJSON+`,"legacyIdAttribute":"psuid"}`)...),
		},
		// partial changes
		{
			name:   "yandex changed without config change leaves the sub table untouched",
			event:  getEvent(testEvent(instance.YandexIDPChangedEventType, instance.AggregateType, []byte(`{"id": "idp-id"}`)), instance.YandexIDPChangedEventMapper),
			reduce: p.reduceYandexIDPChanged,
			want:   extWant("instance", extTouchExecution()),
		},
		{
			name: "yandex changed secret only",
			event: getEvent(testEvent(org.YandexIDPChangedEventType, org.AggregateType,
				[]byte(`{"id": "idp-id", "clientSecret": `+extSecretEventJSON+`}`),
			), org.YandexIDPChangedEventMapper),
			reduce: p.reduceYandexIDPChanged,
			want: extWant("org", extTouchExecution(), execution{
				expectedStmt: extIDPTemplateMergeStmt,
				expectedArgs: []interface{}{[]byte(`{"clientSecret":` + extSecretStoredJSON + `}`), "idp-id", "instance-id"},
			}),
		},
		{
			name:   "vkid changed without config change leaves the sub table untouched",
			event:  getEvent(testEvent(org.VKIDIDPChangedEventType, org.AggregateType, []byte(`{"id": "idp-id"}`)), org.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want:   extWant("org", extTouchExecution()),
		},
		// deletion of the service token
		{
			name: "instance vkid changed removes the service token",
			event: getEvent(testEvent(instance.VKIDIDPChangedEventType, instance.AggregateType,
				[]byte(`{"id": "idp-id", "removeServiceToken": true}`),
			), instance.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want: extWant("instance", extTouchExecution(), execution{
				expectedStmt: extIDPTemplateDropStmt,
				expectedArgs: []interface{}{"idp-id", "instance-id"},
			}),
		},
		{
			name: "org vkid changed removes the service token and changes the client ID",
			event: getEvent(testEvent(org.VKIDIDPChangedEventType, org.AggregateType,
				[]byte(`{"id": "idp-id", "removeServiceToken": true, "clientId": "new-client-id"}`),
			), org.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want: extWant("org", extTouchExecution(), execution{
				expectedStmt: extIDPTemplateSwapStmt,
				expectedArgs: []interface{}{[]byte(`{"clientId":"new-client-id"}`), "idp-id", "instance-id"},
			}),
		},
		{
			// the commands never push both, the projection applies them in the order of the write model
			name: "vkid changed with removal and new service token keeps the new token",
			event: getEvent(testEvent(instance.VKIDIDPChangedEventType, instance.AggregateType,
				[]byte(`{"id": "idp-id", "removeServiceToken": true, "serviceToken": `+extSecretEventJSON+`}`),
			), instance.VKIDIDPChangedEventMapper),
			reduce: p.reduceVKIDIDPChanged,
			want: extWant("instance", extTouchExecution(), execution{
				expectedStmt: extIDPTemplateSwapStmt,
				expectedArgs: []interface{}{[]byte(`{"serviceToken":` + extSecretStoredJSON + `}`), "idp-id", "instance-id"},
			}),
		},
		// the migration of a generic OAuth provider, its payload is the one of an added Yandex ID provider
		{
			name:   "instance generic oauth migrated to yandex",
			event:  getEvent(testEvent(instance.OAuthIDPMigratedYandexEventType, instance.AggregateType, yandexAdded), instance.OAuthIDPMigratedYandexEventMapper),
			reduce: p.reduceOAuthIDPMigratedYandex,
			want:   extWant("instance", extMigratedExecutions(yandexAddedConfig)...),
		},
		{
			name:   "org generic oauth migrated to yandex",
			event:  getEvent(testEvent(org.OAuthIDPMigratedYandexEventType, org.AggregateType, yandexAdded), org.OAuthIDPMigratedYandexEventMapper),
			reduce: p.reduceOAuthIDPMigratedYandex,
			want:   extWant("org", extMigratedExecutions(yandexAddedConfig)...),
		},
		// removal uses the generic reducer, the foreign key cascades to the sub table
		{
			name:   "instance removal",
			event:  getEvent(testEvent(instance.IDPRemovedEventType, instance.AggregateType, []byte(`{"id": "idp-id"}`)), instance.IDPRemovedEventMapper),
			reduce: p.reduceIDPRemoved,
			want: extWant("instance", execution{
				expectedStmt: extIDPTemplateRemoveStmt,
				expectedArgs: []interface{}{"idp-id", "instance-id"},
			}),
		},
		{
			name:   "org removal",
			event:  getEvent(testEvent(org.IDPRemovedEventType, org.AggregateType, []byte(`{"id": "idp-id"}`)), org.IDPRemovedEventMapper),
			reduce: p.reduceIDPRemoved,
			want: extWant("org", execution{
				expectedStmt: extIDPTemplateRemoveStmt,
				expectedArgs: []interface{}{"idp-id", "instance-id"},
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.reduce(tt.event(t))
			require.NoError(t, err)
			assertReduce(t, got, err, IDPTemplateTable, tt.want)
		})
	}
}

func TestIDPTemplateProjection_reducesExtWrongEvent(t *testing.T) {
	p := &idpTemplateProjection{}
	relational := &relationalTablesProjection{}
	for name, reduce := range map[string]func(eventstore.Event) (*handler.Statement, error){
		"yandex added":              p.reduceYandexIDPAdded,
		"yandex changed":            p.reduceYandexIDPChanged,
		"vkid added":                p.reduceVKIDIDPAdded,
		"vkid changed":              p.reduceVKIDIDPChanged,
		"relational yandex added":   relational.reduceYandexIDPAdded,
		"relational yandex changed": relational.reduceYandexIDPChanged,
		"relational vkid added":     relational.reduceVKIDIDPAdded,
		"relational vkid changed":   relational.reduceVKIDIDPChanged,
		"oauth migrated":            p.reduceOAuthIDPMigratedYandex,
		"relational oauth migrated": relational.reduceOAuthIDPMigratedYandex,
	} {
		t.Run(name, func(t *testing.T) {
			event := getEvent(testEvent(instance.GoogleIDPAddedEventType, instance.AggregateType, []byte(`{"id": "idp-id"}`)), instance.GoogleIDPAddedEventMapper)(t)
			_, err := reduce(event)
			assert.ErrorContains(t, err, "EXTIDP-")
		})
	}
}

// Every fork event must be registered exactly once, in the entry of its aggregate type,
// next to the generic removal events. The upstream reducers must stay registered.
func TestProjection_ExtReducersRegistered(t *testing.T) {
	forkEvents := map[eventstore.AggregateType][]eventstore.EventType{
		instance.AggregateType: {
			instance.YandexIDPAddedEventType,
			instance.YandexIDPChangedEventType,
			instance.VKIDIDPAddedEventType,
			instance.VKIDIDPChangedEventType,
			instance.OAuthIDPMigratedYandexEventType,
		},
		org.AggregateType: {
			org.YandexIDPAddedEventType,
			org.YandexIDPChangedEventType,
			org.VKIDIDPAddedEventType,
			org.VKIDIDPChangedEventType,
			org.OAuthIDPMigratedYandexEventType,
		},
	}
	upstreamEvents := map[eventstore.AggregateType][]eventstore.EventType{
		instance.AggregateType: {instance.GoogleIDPAddedEventType, instance.OAuthIDPChangedEventType, instance.IDPRemovedEventType},
		org.AggregateType:      {org.GoogleIDPAddedEventType, org.OAuthIDPChangedEventType, org.IDPRemovedEventType},
	}

	for name, projection := range map[string]handler.Projection{
		"template":   &idpTemplateProjection{},
		"relational": &relationalTablesProjection{},
	} {
		t.Run(name, func(t *testing.T) {
			registered := make(map[eventstore.AggregateType]map[eventstore.EventType]int)
			// twice, so that appending to the upstream entries must not accumulate between calls
			projection.Reducers()
			for _, aggregate := range projection.Reducers() {
				require.NotContains(t, registered, aggregate.Aggregate, "aggregate type registered twice")
				registered[aggregate.Aggregate] = make(map[eventstore.EventType]int)
				for _, reducer := range aggregate.EventReducers {
					require.NotNil(t, reducer.Reduce, reducer.Event)
					registered[aggregate.Aggregate][reducer.Event]++
				}
			}
			for _, events := range []map[eventstore.AggregateType][]eventstore.EventType{forkEvents, upstreamEvents} {
				for aggregate, types := range events {
					for _, eventType := range types {
						assert.Equal(t, 1, registered[aggregate][eventType], eventType)
					}
				}
			}
		})
	}
}

type recordingExecuter struct {
	statements []string
}

func (r *recordingExecuter) Exec(statement string, _ ...interface{}) (sql.Result, error) {
	r.statements = append(r.statements, statement)
	return nil, nil
}

// The sub table is created by the Init check on an existing database, where all other tables exist.
// This requires that every statement of the check skips existing relations.
func TestIDPTemplateProjection_initExtTable(t *testing.T) {
	executer := &recordingExecuter{}
	check := new(idpTemplateProjection).Init()
	require.Len(t, check.Executes, 1)
	_, err := check.Executes[0](t.Context(), executer, IDPTemplateTable)
	require.NoError(t, err)
	require.Len(t, executer.statements, 2)
	assert.Equal(t, "SAVEPOINT exec_stmt", executer.statements[0])

	ddl := executer.statements[1]
	assert.Contains(t, ddl, "CREATE TABLE IF NOT EXISTS projections.idp_templates6_ext ("+
		"idp_id TEXT NOT NULL,instance_id TEXT NOT NULL,config JSONB NOT NULL, "+
		"PRIMARY KEY (instance_id, idp_id), "+
		"CONSTRAINT fk_ext_ref_idp_templates6 FOREIGN KEY (instance_id,idp_id) REFERENCES projections.idp_templates6 ON DELETE CASCADE);")

	for _, statement := range strings.Split(ddl, ";") {
		if statement == "" {
			continue
		}
		assert.Truef(t,
			strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS ") || strings.HasPrefix(statement, "CREATE INDEX IF NOT EXISTS "),
			"statement fails or changes data on an existing database: %s", statement)
	}
}
