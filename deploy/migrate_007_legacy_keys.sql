-- Legacy org keys: copy every organizations.api_key hash into api_keys so the
-- key is listed in the dashboard and can be revoked. Orgs created by GitHub
-- sign-in already have the row; email sign-ups before this release do not.
-- After this runs, auth.js only accepts a legacy hash that api_keys does not
-- know, which is none.
INSERT INTO api_keys (org_id, name, key_hash, scopes)
SELECT o.id, 'initial', o.api_key, '{org:admin}'
FROM organizations o
WHERE NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.key_hash = o.api_key);
