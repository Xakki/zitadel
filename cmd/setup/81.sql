ALTER TABLE IF EXISTS projections.idp_templates6 ADD COLUMN IF NOT EXISTS icon TEXT;
ALTER TABLE IF EXISTS projections.idp_templates6 ADD COLUMN IF NOT EXISTS assume_email_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE IF EXISTS projections.idp_templates6_oauth2 ADD COLUMN IF NOT EXISTS field_mapping JSONB;
