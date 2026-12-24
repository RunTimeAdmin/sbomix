'use strict';

// deleteOrgIfSubscription against a real Postgres: the org goes only while its
// stored subscription matches, null included. Needs DATABASE_URL; skipped
// without it. CI runs it in the Postgres job.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');

const db = require('../src/api/db');
const { deleteOrgIfSubscription } = require('../src/api/repositories/orgsRepo');

const tag = crypto.randomBytes(6).toString('hex');
let dbAvailable = false;

async function makeOrg(subId) {
    const { rows } = await db.query(
        `INSERT INTO organizations (name, email, api_key, plan, stripe_subscription_id)
         VALUES ('Delete Test Org', $1, $2, 'free', $3) RETURNING id`,
        [`integration-test-del-${tag}-${crypto.randomBytes(3).toString('hex')}@sbomix.test`, crypto.randomBytes(20).toString('hex'), subId]
    );
    return rows[0].id;
}
const exists = async (id) => (await db.query('SELECT 1 FROM organizations WHERE id = $1', [id])).rowCount === 1;

before(async () => {
    try { await db.query('SELECT 1'); dbAvailable = true; } catch { /* skipped below */ }
});

after(async () => {
    if (dbAvailable) await db.query(`DELETE FROM organizations WHERE email LIKE $1`, [`integration-test-del-${tag}-%`]);
    await db.pool.end().catch(() => {});
});

test('the org is deleted only while the stored subscription still matches', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const withSub = await makeOrg(`sub_itest_${tag}`);
    assert.strictEqual(await deleteOrgIfSubscription(db, withSub, null), false, 'read as none, but a checkout stored one');
    assert.strictEqual(await deleteOrgIfSubscription(db, withSub, 'sub_other'), false);
    assert.strictEqual(await exists(withSub), true);
    assert.strictEqual(await deleteOrgIfSubscription(db, withSub, `sub_itest_${tag}`), true);
    assert.strictEqual(await exists(withSub), false);

    const noSub = await makeOrg(null);
    assert.strictEqual(await deleteOrgIfSubscription(db, noSub, 'sub_x'), false);
    assert.strictEqual(await deleteOrgIfSubscription(db, noSub, null), true);
    assert.strictEqual(await exists(noSub), false);
});
