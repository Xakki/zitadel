package projection

import (
	"testing"

	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/eventstore"
	"github.com/zitadel/zitadel/internal/eventstore/handler/v2"
	"github.com/zitadel/zitadel/internal/repository/instance"
	"github.com/zitadel/zitadel/internal/repository/org"
)

func TestIDPTemplateProjection_reducesIconFieldMapping(t *testing.T) {
	tests := []struct {
		name   string
		event  func(t *testing.T) eventstore.Event
		reduce func(event eventstore.Event) (*handler.Statement, error)
		want   wantReduce
	}{
		{
			name: "instance reduceOAuthIDPAdded with icon, field mapping and assume email verified",
			event: getEvent(
				testEvent(
					instance.OAuthIDPAddedEventType,
					instance.AggregateType,
					[]byte(`{
	"id": "idp-id",
	"name": "yandex",
	"clientId": "client_id",
	"clientSecret": {"cryptoType": 0, "algorithm": "RSA-265", "keyId": "key-id"},
	"authorizationEndpoint": "auth",
	"tokenEndpoint": "token",
	"userEndpoint": "user",
	"idAttribute": "id",
	"icon": "data:image/svg+xml;base64,PHN2Zy8+",
	"fieldMapping": {"email": ["default_email", "emails.0"], "familyName": ["last_name"]},
	"assumeEmailVerified": true
}`),
				), instance.OAuthIDPAddedEventMapper),
			reduce: (&idpTemplateProjection{}).reduceOAuthIDPAdded,
			want: wantReduce{
				aggregateType: eventstore.AggregateType("instance"),
				sequence:      15,
				executer: &testExecuter{
					executions: []execution{
						{
							expectedStmt: idpTemplateInsertWithIconStmt,
							expectedArgs: []interface{}{
								"idp-id",
								anyArg{},
								anyArg{},
								uint64(15),
								"ro-id",
								"instance-id",
								domain.IDPStateActive,
								"yandex",
								domain.IdentityProviderTypeSystem,
								domain.IDPTypeOAuth,
								false,
								false,
								false,
								false,
								domain.AutoLinkingOptionUnspecified,
								true,
								"data:image/svg+xml;base64,PHN2Zy8+",
							},
						},
						{
							expectedStmt: "INSERT INTO projections.idp_templates6_oauth2 (idp_id, instance_id, client_id, client_secret, authorization_endpoint, token_endpoint, user_endpoint, scopes, id_attribute, use_pkce, field_mapping) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
							expectedArgs: []interface{}{
								"idp-id",
								"instance-id",
								"client_id",
								anyArg{},
								"auth",
								"token",
								"user",
								database.TextArray[string](nil),
								"id",
								false,
								[]byte(`{"email":["default_email","emails.0"],"familyName":["last_name"]}`),
							},
						},
					},
				},
			},
		},
		{
			name: "org reduceOAuthIDPChanged clears icon and field mapping",
			event: getEvent(
				testEvent(
					org.OAuthIDPChangedEventType,
					org.AggregateType,
					[]byte(`{"id": "idp-id", "icon": "", "fieldMapping": {}}`),
				), org.OAuthIDPChangedEventMapper),
			reduce: (&idpTemplateProjection{}).reduceOAuthIDPChanged,
			want: wantReduce{
				aggregateType: eventstore.AggregateType("org"),
				sequence:      15,
				executer: &testExecuter{
					executions: []execution{
						{
							expectedStmt: "UPDATE projections.idp_templates6 SET (change_date, sequence, icon) = ($1, $2, $3) WHERE (id = $4) AND (instance_id = $5)",
							expectedArgs: []interface{}{
								anyArg{},
								uint64(15),
								nil,
								"idp-id",
								"instance-id",
							},
						},
						{
							expectedStmt: "UPDATE projections.idp_templates6_oauth2 SET field_mapping = $1 WHERE (idp_id = $2) AND (instance_id = $3)",
							expectedArgs: []interface{}{
								nil,
								"idp-id",
								"instance-id",
							},
						},
					},
				},
			},
		},
		{
			name: "instance reduceOIDCIDPChanged sets icon and assume email verified",
			event: getEvent(
				testEvent(
					instance.OIDCIDPChangedEventType,
					instance.AggregateType,
					[]byte(`{"id": "idp-id", "icon": "data:image/png;base64,iVBORw0KGgo=", "assumeEmailVerified": true}`),
				), instance.OIDCIDPChangedEventMapper),
			reduce: (&idpTemplateProjection{}).reduceOIDCIDPChanged,
			want: wantReduce{
				aggregateType: eventstore.AggregateType("instance"),
				sequence:      15,
				executer: &testExecuter{
					executions: []execution{
						{
							expectedStmt: "UPDATE projections.idp_templates6 SET (assume_email_verified, change_date, sequence, icon) = ($1, $2, $3, $4) WHERE (id = $5) AND (instance_id = $6)",
							expectedArgs: []interface{}{
								true,
								anyArg{},
								uint64(15),
								"data:image/png;base64,iVBORw0KGgo=",
								"idp-id",
								"instance-id",
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.reduce(tt.event(t))
			assertReduce(t, got, err, IDPTemplateTable, tt.want)
		})
	}
}
