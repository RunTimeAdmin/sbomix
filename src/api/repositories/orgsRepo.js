'use strict';

async function findByEmail(db, email) {
    const { rows } = await db.query(
        `SELECT id, name FROM organizations WHERE email = $1`,
        [email]
    );
    return rows[0] || null;
}

async function getSettings(db, orgId) {
    const { rows } = await db.query(
        `SELECT vuln_alerts, plan, subscription_status, current_period_end
         FROM organizations WHERE id = $1`,
        [orgId]
    );
    return rows[0] || null;
}

async function updateVulnAlerts(db, orgId, enabled) {
    await db.query(
        `UPDATE organizations SET vuln_alerts = $1 WHERE id = $2`,
        [enabled, orgId]
    );
}

// Deletes the org only while its stored subscription is still subId (null for
// none), so a checkout that lands mid-delete is not left billing a deleted org.
async function deleteOrgIfSubscription(db, orgId, subId) {
    const r = await db.query(
        `DELETE FROM organizations WHERE id = $1 AND stripe_subscription_id IS NOT DISTINCT FROM $2`,
        [orgId, subId]
    );
    return r.rowCount > 0;
}

async function createOrg(client, name, email, keyHash) {
    const { rows } = await client.query(
        `INSERT INTO organizations (name, email, api_key, plan, trial_ends_at)
         VALUES ($1, $2, $3, 'trial', NOW() + interval '14 days')
         RETURNING id, name`,
        [name, email, keyHash]
    );
    return rows[0];
}

// email_verifications.token holds the HMAC of the emailed token, never the token.
async function findEmailVerification(db, tokenHash) {
    const { rows } = await db.query(
        `SELECT email, org_name FROM email_verifications WHERE token = $1 AND expires_at > NOW()`,
        [tokenHash]
    );
    return rows[0] || null;
}

// Uses the link up. Of two requests with the same link, only one gets the row.
async function consumeEmailVerification(db, tokenHash) {
    const { rows } = await db.query(
        `DELETE FROM email_verifications WHERE token = $1 AND expires_at > NOW()
         RETURNING email, org_name`,
        [tokenHash]
    );
    return rows[0] || null;
}

async function upsertEmailVerification(db, email, orgName, tokenHash, expiresAt) {
    await db.query(
        `INSERT INTO email_verifications (email, org_name, token, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (email) DO UPDATE
           SET org_name   = EXCLUDED.org_name,
               token      = EXCLUDED.token,
               expires_at = EXCLUDED.expires_at,
               created_at = NOW()`,
        [email, orgName, tokenHash, expiresAt]
    );
}

// Locks the org row until the transaction ends, so concurrent requests for one
// org check and use their plan limits one at a time. NO KEY UPDATE still lets
// other transactions insert rows that reference the org.
async function lockForPlanLimits(db, orgId) {
    const { rows } = await db.query(
        `SELECT plan, subscription_status, trial_ends_at
         FROM organizations WHERE id = $1 FOR NO KEY UPDATE`,
        [orgId]
    );
    return rows[0] || null;
}

module.exports = {
    findByEmail,
    lockForPlanLimits,
    getSettings,
    updateVulnAlerts,
    deleteOrgIfSubscription,
    createOrg,
    findEmailVerification,
    consumeEmailVerification,
    upsertEmailVerification,
};
