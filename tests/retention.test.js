'use strict';

// SBOM history retention. The window tests need no database. The prune tests
// run against a real Postgres (DATABASE_URL; skipped without it, CI runs them in
// the Postgres job). They pin "now" to a date in the past, so rows that other
// test files create at the real time are always newer than every cutoff.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const db = require('../src/api/db');
const { pruneExpiredSboms, retentionDaysFor, retentionEnabled } = require('../src/api/services/retentionService');

const NOW = new Date('2026-06-20T12:00:00Z');   // month starts 2026-06-01
const day = (iso) => new Date(`${iso}T12:00:00Z`);

test('window follows the effective plan', () => {
    const cases = [
        [{ plan: 'free' }, 7],
        [{ plan: 'starter', subscription_status: 'active' }, 30],
        [{ plan: 'team', subscription_status: 'past_due' }, 180],     // Stripe still retrying
        [{ plan: 'team', subscription_status: 'canceled' }, 7],
        [{ plan: 'business', subscription_status: 'unpaid' }, 7],
        [{ plan: 'trial', trial_ends_at: day('2026-06-25') }, 30],
        [{ plan: 'trial', trial_ends_at: day('2026-06-01') }, 7],
        [{ plan: 'trial', trial_ends_at: null }, 7],
        [{ plan: 'business', subscription_status: 'active' }, 365],
        [{ plan: 'enterprise', subscription_status: 'active' }, null], // never expires
        [{ plan: 'enterprise', subscription_status: 'canceled' }, 7],  // lapsed is lapsed, as for limits
        [{ plan: 'gold' }, 7],                                         // unknown plan: free window
    ];
    for (const [org, days] of cases) {
        assert.equal(retentionDaysFor(org, NOW), days, JSON.stringify(org));
    }
});

test('the worker job is off unless SBOM_RETENTION_ENABLED is exactly true', () => {
    assert.equal(retentionEnabled({}), false);
    assert.equal(retentionEnabled({ SBOM_RETENTION_ENABLED: 'false' }), false);
    assert.equal(retentionEnabled({ SBOM_RETENTION_ENABLED: '1' }), false);
    assert.equal(retentionEnabled({ SBOM_RETENTION_ENABLED: 'true' }), true);
});

const tag = crypto.randomBytes(6).toString('hex');
const ids = {};          // name -> sbom id
const extra = {};        // a component and a scan job linked to a deleted SBOM
let dbAvailable = false;

async function org(name, cols) {
    const { rows: [o] } = await db.query(
        `INSERT INTO organizations (name, email, api_key, plan, subscription_status, trial_ends_at)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
        [name, `retention-${name}-${tag}@sbomix.test`, crypto.randomBytes(20).toString('hex'),
         cols.plan, cols.subscription_status || null, cols.trial_ends_at || null]
    );
    return o.id;
}

async function app(orgId, name) {
    const { rows: [a] } = await db.query(
        'INSERT INTO applications (org_id, name) VALUES ($1, $2) RETURNING id', [orgId, name]);
    return a.id;
}

// SBOMs for one app, oldest first; the last one is recorded as the app's latest
// unless `pointer` names another (a stale app_latest_sboms row).
async function history(orgId, appId, entries, pointer = entries.length - 1) {
    for (const [i, [name, iso]] of entries.entries()) {
        const { rows: [s] } = await db.query(
            'INSERT INTO sboms (app_id, org_id, created_at) VALUES ($1, $2, $3) RETURNING id',
            [appId, orgId, day(iso)]);
        ids[name] = s.id;
        if (i === pointer) {
            await db.query(
                `INSERT INTO app_latest_sboms (app_id, org_id, sbom_id, created_at)
                 VALUES ($1, $2, $3, $4)`, [appId, orgId, s.id, day(iso)]);
        }
    }
}

async function surviving() {
    const { rows } = await db.query('SELECT id FROM sboms WHERE id = ANY($1)', [Object.values(ids)]);
    const live = new Set(rows.map((r) => r.id));
    return Object.keys(ids).filter((name) => live.has(ids[name])).sort();
}

const KEPT = [
    'free_jun05',        // 15 days old, but this month counts toward the monthly scan limit
    'free_jun19', 'free_mar01_only',      // each app's latest, however old
    'stale_apr01_pointer', 'stale_may10_newest',   // pointer and real newest both kept
    'trial_may25', 'trial_jun19', 'expired_jun19', 'canceled_jun19',
    'pastdue_may25', 'pastdue_jun19',
    'team_jan01', 'team_jun19',           // 170 days old, inside 180
    'ent_2020', 'ent_jun19',              // enterprise never expires
].sort();

before(async () => {
    try {
        await db.query('SELECT 1');
        dbAvailable = true;
    } catch {
        return;
    }
    const free = await org('free', { plan: 'free' });
    await history(free, await app(free, 'a'), [
        ['free_may10', '2026-05-10'], ['free_jun05', '2026-06-05'], ['free_jun19', '2026-06-19']]);
    await history(free, await app(free, 'b'), [['free_mar01_only', '2026-03-01']]);
    await history(free, await app(free, 'c'), [
        ['stale_mar01', '2026-03-01'], ['stale_apr01_pointer', '2026-04-01'], ['stale_may10_newest', '2026-05-10']], 1);

    const trial = await org('trial', { plan: 'trial', trial_ends_at: day('2026-06-25') });
    await history(trial, await app(trial, 'a'), [
        ['trial_may15', '2026-05-15'], ['trial_may25', '2026-05-25'], ['trial_jun19', '2026-06-19']]);

    const expired = await org('expired', { plan: 'trial', trial_ends_at: day('2026-06-01') });
    await history(expired, await app(expired, 'a'), [
        ['expired_may25', '2026-05-25'], ['expired_jun19', '2026-06-19']]);

    const canceled = await org('canceled', { plan: 'starter', subscription_status: 'canceled' });
    await history(canceled, await app(canceled, 'a'), [
        ['canceled_may25', '2026-05-25'], ['canceled_jun19', '2026-06-19']]);

    const pastDue = await org('pastdue', { plan: 'starter', subscription_status: 'past_due' });
    await history(pastDue, await app(pastDue, 'a'), [
        ['pastdue_may15', '2026-05-15'], ['pastdue_may25', '2026-05-25'], ['pastdue_jun19', '2026-06-19']]);

    const team = await org('team', { plan: 'team', subscription_status: 'active' });
    await history(team, await app(team, 'a'), [
        ['team_nov01', '2025-11-01'], ['team_jan01', '2026-01-01'], ['team_jun19', '2026-06-19']]);

    const ent = await org('ent', { plan: 'enterprise', subscription_status: 'active' });
    await history(ent, await app(ent, 'a'), [['ent_2020', '2020-01-01'], ['ent_jun19', '2026-06-19']]);

    // Rows that hang off an SBOM due for deletion.
    const { rows: [c] } = await db.query(
        `INSERT INTO components (org_id, purl, name, version, ecosystem)
         VALUES ($1, 'pkg:npm/left-pad@1.0.0', 'left-pad', '1.0.0', 'npm') RETURNING id`, [free]);
    extra.component = c.id;
    await db.query('INSERT INTO sbom_components (sbom_id, component_id) VALUES ($1, $2)', [ids.free_may10, c.id]);
    const { rows: [j] } = await db.query(
        `INSERT INTO scan_jobs (org_id, repo, status, sbom_id) VALUES ($1, 'o/r', 'done', $2) RETURNING id`,
        [free, ids.free_may10]);
    extra.job = j.id;
});

after(async () => {
    if (dbAvailable) {
        await db.query('DELETE FROM organizations WHERE email LIKE $1', [`retention-%-${tag}@sbomix.test`]);
    }
    await db.pool.end().catch(() => {});
});

test('prune deletes only SBOMs past the window, keeping each app\'s latest and this month', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');

    const res = await pruneExpiredSboms(db, NOW);
    assert.deepEqual(await surviving(), KEPT);
    assert.ok(res.deleted >= 6, `deleted ${res.deleted}`);

    // The latest pointers survive, so every app still shows in the dashboard.
    const { rows: [l] } = await db.query(
        'SELECT COUNT(*)::int AS n FROM app_latest_sboms WHERE sbom_id = ANY($1)', [Object.values(ids)]);
    assert.equal(l.n, 9);

    // Deleting an SBOM takes its component links and unlinks its scan job;
    // the component and the job record stay.
    const { rows: [sc] } = await db.query(
        'SELECT COUNT(*)::int AS n FROM sbom_components WHERE sbom_id = $1', [ids.free_may10]);
    assert.equal(sc.n, 0);
    const { rows: [job] } = await db.query('SELECT sbom_id FROM scan_jobs WHERE id = $1', [extra.job]);
    assert.equal(job.sbom_id, null);
    const { rows: [comp] } = await db.query('SELECT COUNT(*)::int AS n FROM components WHERE id = $1', [extra.component]);
    assert.equal(comp.n, 1);
});

test('a second run deletes nothing more', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');

    await pruneExpiredSboms(db, NOW);
    assert.deepEqual(await surviving(), KEPT);
});

test('with no date given, the cutoff comes from the database clock', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');

    // The real date is months after NOW, so June is no longer the current month
    // and the free org's June 5 SBOM is past its window; the latest ones stay.
    await pruneExpiredSboms(db);
    const left = await surviving();
    assert.ok(!left.includes('free_jun05'), left.join(', '));
    for (const name of ['free_jun19', 'free_mar01_only', 'stale_apr01_pointer', 'stale_may10_newest', 'ent_2020']) {
        assert.ok(left.includes(name), `${name} missing: ${left.join(', ')}`);
    }
});
