package setup

import (
	"context"
	_ "embed"

	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
)

var (
	//go:embed 81.sql
	addIDPTemplate6IconFieldMapping string
)

// IDPTemplate6IconFieldMapping adds the icon and assume_email_verified columns to the IdP template table
// and the field_mapping column to the OAuth IdP template table.
type IDPTemplate6IconFieldMapping struct {
	dbClient *database.DB
}

func (mig *IDPTemplate6IconFieldMapping) Execute(ctx context.Context, _ eventstore.Event) error {
	_, err := mig.dbClient.ExecContext(ctx, addIDPTemplate6IconFieldMapping)
	return err
}

func (mig *IDPTemplate6IconFieldMapping) String() string {
	return "81_idp_templates6_add_icon_field_mapping"
}
