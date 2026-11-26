package setup

import (
	"context"
	_ "embed"

	"github.com/zitadel/zitadel/internal/database"
	"github.com/zitadel/zitadel/internal/eventstore"
)

var (
	//go:embed x01_idp_icon_field_mapping.sql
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

// String returns the stored identity of this step.
//
// The name is frozen: setup records it in the eventstore (system.migration.* events) and this step has already
// run in production under this name. The "81_" prefix is historical. The files and the Steps field carry the
// fork prefix "x01" so that they cannot clash with upstream step 81.
// Changing the returned value would run the step again under the new name.
func (mig *IDPTemplate6IconFieldMapping) String() string {
	return "81_idp_templates6_add_icon_field_mapping"
}
