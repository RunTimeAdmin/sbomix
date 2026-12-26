-- An org's own package gets a row of its own in components, next to a public package with
-- the same name and version. Until now they shared one, vulnerabilities included.
-- Run this right before the new API and worker start: the old ones can't store an SBOM
-- without the old key, the new ones not without the new one. Rows that are there stay as
-- they are; an app's own packages move to rows of their own with its next SBOM.
BEGIN;
ALTER TABLE components ADD COLUMN IF NOT EXISTS is_own BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX IF NOT EXISTS components_org_id_purl_is_own_key ON components (org_id, purl, is_own);
ALTER TABLE components DROP CONSTRAINT IF EXISTS components_org_id_purl_key;
COMMIT;
