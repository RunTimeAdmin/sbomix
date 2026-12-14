'use strict';

// New keys expire after a year unless the caller passes a lifetime, or null
// for a key that never expires (S-18). This default also covers the welcome
// keys made at sign-up and GitHub sign-in.
const DEFAULT_KEY_DAYS = 365;

async function createKey(db, orgId, name, keyHash, scopes, expiresInDays = DEFAULT_KEY_DAYS) {
    const { rows } = await db.query(
        `INSERT INTO api_keys (org_id, name, key_hash, scopes, expires_at)
         VALUES ($1, $2, $3, $4,
                 CASE WHEN $5::int IS NULL THEN NULL ELSE NOW() + make_interval(days => $5::int) END)
         RETURNING id, name, scopes, created_at, expires_at`,
        [orgId, name, keyHash, scopes, expiresInDays]
    );
    return rows[0];
}

async function listKeys(db, orgId) {
    const { rows } = await db.query(
        `SELECT id, name, scopes, created_at, last_used_at, expires_at
         FROM api_keys
         WHERE org_id = $1 AND revoked_at IS NULL
         ORDER BY created_at`,
        [orgId]
    );
    return rows;
}

async function revokeKey(db, orgId, keyId) {
    const { rowCount } = await db.query(
        `UPDATE api_keys SET revoked_at = NOW()
         WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL`,
        [keyId, orgId]
    );
    return rowCount > 0;
}

module.exports = { DEFAULT_KEY_DAYS, createKey, listKeys, revokeKey };
