-- An org's own package gets a row of its own in components, next to a public package with
-- the same name and version. Until now they shared one, vulnerabilities included.
-- Run this right before the new API and worker start: the old ones can't store an SBOM
-- without the old key, the new ones not without the new one. It can run twice.
--
-- Rows that are there stay as they are; an app's own packages move to rows of their own
-- with its next SBOM. A VEX statement made for an own package stays with the public one, and
-- hides its vulnerability. Once every app has a new SBOM, this lists the ones to look at:
--
--   SELECT c.org_id, c.purl, vx.osv_id, vx.status
--   FROM vex_statements vx JOIN components c ON c.id = vx.component_id
--   WHERE NOT c.is_own AND EXISTS (
--       SELECT 1 FROM components o WHERE o.org_id = c.org_id AND o.purl = c.purl AND o.is_own);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = 'components'::regclass AND conname = 'components_org_id_purl_is_own_key') THEN
        ALTER TABLE components
            ADD COLUMN is_own BOOLEAN NOT NULL DEFAULT FALSE,
            DROP CONSTRAINT components_org_id_purl_key,
            ADD CONSTRAINT components_org_id_purl_is_own_key UNIQUE (org_id, purl, is_own);
    END IF;
END $$;
