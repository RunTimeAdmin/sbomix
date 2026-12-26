'use strict';

/**
 * Integration tests: ingest service + scan queue against a live Postgres DB.
 *
 * Requires DATABASE_URL env var pointing to a test database.
 * Skipped automatically when no DB is reachable.
 */

const { test, before, after } = require('node:test');
const assert = require('node:assert');

let db;
let dbAvailable = false;

before(async () => {
    try {
        db = require('../src/api/db');
        await db.query('SELECT 1');
        dbAvailable = true;
    } catch {
        return;
    }

    await db.query(`DELETE FROM scan_jobs WHERE repo LIKE 'sbomix-test/%'`);
    await db.query(`DELETE FROM sboms WHERE org_id IN (
        SELECT id FROM organizations WHERE email LIKE 'integration-test%@sbomix.test'
    )`);
    await db.query(`DELETE FROM organizations WHERE email LIKE 'integration-test%@sbomix.test'`);
});

after(async () => {
    if (!db) return;
    try {
        if (dbAvailable) {
            await db.query(`DELETE FROM scan_jobs WHERE repo LIKE 'sbomix-test/%'`);
            await db.query(`DELETE FROM organizations WHERE email LIKE 'integration-test%@sbomix.test'`);
        }
    } finally {
        await db.pool.end().catch(() => {});
    }
});

async function createTestOrg() {
    const crypto = require('crypto');
    const hmacSecret = process.env.HMAC_SECRET || 'test-secret';
    const key  = crypto.randomBytes(20).toString('hex');
    const hash = crypto.createHmac('sha256', hmacSecret).update(key).digest('hex');

    // Unique email per call — organizations.email is UNIQUE, and multiple tests
    // each create their own org, so a fixed address would collide.
    const email = `integration-test-${crypto.randomBytes(6).toString('hex')}@sbomix.test`;
    const { rows: [org] } = await db.query(
        `INSERT INTO organizations (name, email, api_key)
         VALUES ('Integration Test Org', $2, $1)
         RETURNING id`,
        [hash, email]
    );
    return { orgId: org.id, apiKey: key };
}

// ── Scan queue ────────────────────────────────────────────────────────────────

test('scan queue: enqueue + claim + done lifecycle', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { enqueueScanJob, claimNextScanJob, markScanDone, countActiveScansForOrg }
        = require('../src/api/services/scanQueue');
    const { orgId } = await createTestOrg();

    const jobId = await enqueueScanJob(orgId, 'sbomix-test/lifecycle', 'main');
    assert.ok(jobId, 'job id returned');

    assert.strictEqual(await countActiveScansForOrg(orgId), 1, 'pending counts as active');

    const job = await claimNextScanJob('test-worker-1');
    assert.ok(job, 'job claimed');
    assert.strictEqual(job.repo, 'sbomix-test/lifecycle');

    assert.strictEqual(await countActiveScansForOrg(orgId), 1, 'running counts as active');

    await markScanDone(job.id, 'sbomix-test', null);
    assert.strictEqual(await countActiveScansForOrg(orgId), 0, 'done not counted as active');
});

test('scan queue: timed_out status persisted correctly', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { enqueueScanJob, claimNextScanJob, markScanFailed, countActiveScansForOrg }
        = require('../src/api/services/scanQueue');
    const { orgId } = await createTestOrg();

    await enqueueScanJob(orgId, 'sbomix-test/timeout', 'main');
    const job = await claimNextScanJob('test-worker-2');
    assert.ok(job);

    await markScanFailed(job.id, 'Scan timed out', 'timed_out');

    const { rows: [row] } = await db.query(
        'SELECT status FROM scan_jobs WHERE id = $1', [job.id]
    );
    assert.strictEqual(row.status, 'timed_out');
    assert.strictEqual(await countActiveScansForOrg(orgId), 0, 'timed_out not counted as active');
});

test('scan queue: stale job recovery respects max_attempts', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { recoverStaleJobs } = require('../src/api/services/scanQueue');
    const { orgId } = await createTestOrg();

    await db.query(
        `INSERT INTO scan_jobs (org_id, repo, ref, status, locked_by, locked_at, attempts, max_attempts)
         VALUES ($1, 'sbomix-test/stale-retry', 'main', 'running',
                 'dead-worker', NOW() - INTERVAL '10 minutes', 1, 2)`,
        [orgId]
    );
    await db.query(
        `INSERT INTO scan_jobs (org_id, repo, ref, status, locked_by, locked_at, attempts, max_attempts)
         VALUES ($1, 'sbomix-test/stale-fail', 'main', 'running',
                 'dead-worker', NOW() - INTERVAL '10 minutes', 2, 2)`,
        [orgId]
    );

    await recoverStaleJobs(5 * 60 * 1000);

    const { rows } = await db.query(
        `SELECT repo, status FROM scan_jobs WHERE org_id = $1 ORDER BY repo`,
        [orgId]
    );
    const byRepo = Object.fromEntries(rows.map((r) => [r.repo, r.status]));
    assert.strictEqual(byRepo['sbomix-test/stale-retry'], 'pending', 'retried job → pending');
    assert.strictEqual(byRepo['sbomix-test/stale-fail'],  'failed',  'exhausted job → failed');
});

// ── Ingest service ────────────────────────────────────────────────────────────

test('ingest: stores SBOM and returns sbomId', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');

    const cyclonedx = {
        bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
        components: [
            { type: 'library', name: 'express', version: '4.18.2',
              purl: 'pkg:npm/express@4.18.2', hashes: [] },
        ],
        vulnerabilities: [],
    };

    const client = await db.pool.connect();
    try {
        await client.query('BEGIN');
        const { sbomId } = await executeIngestTx(client, orgId, 'ingest-test-app', {
            version: '1.0.0', commit: 'abc1234', branch: 'main',
            cyclonedx, spdx: null, aibom: null,
            stats: { totalComponents: 1, vulnerabilities: 0, critical: 0,
                     qualityScore: 75, ecosystems: ['npm'] },
        });
        await client.query('COMMIT');

        assert.ok(sbomId, 'sbomId returned');
        const { rows: [sbom] } = await db.query(
            'SELECT component_count, aibom FROM sboms WHERE id = $1', [sbomId]
        );
        assert.strictEqual(sbom.component_count, 1);
        assert.strictEqual(sbom.aibom, null);
    } catch (e) {
        await client.query('ROLLBACK');
        throw e;
    } finally {
        client.release();
    }
});

test('ingest: stores a license id, name or expression', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const licenses = { a: [{ license: { id: 'MIT' } }], b: [{ license: { name: 'Custom' } }], c: [{ expression: 'MIT OR Zlib' }], d: undefined };
    const components = Object.entries(licenses).map(([name, value]) => (
        { type: 'library', name, version: '1.0.0', purl: `pkg:npm/${name}@1.0.0`, licenses: value }));
    await db.tx((c) => executeIngestTx(c, orgId, 'license-app', { version: '1', cyclonedx: { ...EMPTY_CDX, components } }));
    const { rows } = await db.query('SELECT license FROM components WHERE org_id = $1 ORDER BY name', [orgId]);
    assert.deepStrictEqual(rows.map((r) => r.license), ['MIT', 'Custom', 'MIT OR Zlib', null]);
});

test('ingest: stores AI-BOM as JSONB object, not string', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');

    const cyclonedx = {
        bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
        components: [], vulnerabilities: [],
    };
    const aibom = {
        schemaVersion: '1.0',
        components: [{ type: 'ml-model', name: 'bert-base-uncased' }],
        threats: [],
    };

    const client = await db.pool.connect();
    try {
        await client.query('BEGIN');
        const { sbomId } = await executeIngestTx(client, orgId, 'aibom-test-app', {
            version: '1.0.0', commit: null, branch: null,
            cyclonedx, spdx: null, aibom,
            stats: { totalComponents: 0, vulnerabilities: 0, critical: 0,
                     qualityScore: 0, ecosystems: [], aiModels: 1, aiThreats: 0, aiCritical: 0 },
        });
        await client.query('COMMIT');

        const { rows: [sbom] } = await db.query(
            'SELECT aibom, ai_models FROM sboms WHERE id = $1', [sbomId]
        );
        assert.strictEqual(typeof sbom.aibom, 'object', 'aibom stored as object, not string');
        assert.ok(sbom.aibom !== null);
        assert.deepStrictEqual(sbom.aibom.components[0].name, 'bert-base-uncased');
    } catch (e) {
        await client.query('ROLLBACK');
        throw e;
    } finally {
        client.release();
    }
});

test('ingest: repeated purls and repeated advisories are stored once instead of failing', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');

    // Monorepo SBOMs from other tools list one purl per path. Postgres rejects an
    // ON CONFLICT DO UPDATE that hits the same row twice in one statement.
    const express = 'pkg:npm/express@4.18.2';
    const cyclonedx = {
        bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
        components: [
            { type: 'library', name: 'express', version: '4.18.2', purl: express },
            { type: 'library', name: 'express', version: '4.18.2', purl: express },
            { type: 'library', name: 'lodash',  version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21' },
        ],
        vulnerabilities: [
            { id: 'GHSA-dup-0001', affects: [{ ref: express }, { ref: express }] },
            { id: 'GHSA-dup-0001', affects: [{ ref: express }] },
            { affects: [{ ref: 'pkg:npm/lodash@4.17.21' }] },   // no id
        ],
    };

    const client = await db.pool.connect();
    try {
        await client.query('BEGIN');
        const { sbomId } = await executeIngestTx(client, orgId, 'dup-purl-app', {
            version: '1.0.0', commit: null, branch: null,
            cyclonedx, spdx: null, aibom: null,
            stats: { totalComponents: 3, vulnerabilities: 3, critical: 0, qualityScore: 0, ecosystems: ['npm'] },
        });
        await client.query('COMMIT');

        const { rows: [sbom] } = await db.query('SELECT component_count FROM sboms WHERE id = $1', [sbomId]);
        assert.strictEqual(sbom.component_count, 2);
        const { rows: comps } = await db.query('SELECT purl FROM components WHERE org_id = $1 ORDER BY purl', [orgId]);
        assert.deepStrictEqual(comps.map((r) => r.purl), [express, 'pkg:npm/lodash@4.17.21']);
        const { rows: vulns } = await db.query('SELECT osv_id FROM vulnerabilities WHERE org_id = $1', [orgId]);
        assert.deepStrictEqual(vulns.map((r) => r.osv_id), ['GHSA-dup-0001']);
    } catch (e) {
        await client.query('ROLLBACK');
        throw e;
    } finally {
        client.release();
    }
});

test("ingest: an org's own package doesn't share a row with a public one of the same name and version", async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    await db.query(`UPDATE organizations SET plan = 'team', subscription_status = 'active' WHERE id = $1`, [orgId]);
    const appsRepo = require('../src/api/repositories/appsRepo');
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const { osvEnrichAsync } = require('../src/api/services/postIngestAnalysis');
    t.mock.method(global, 'fetch', async (url) => ({ ok: true, json: async () => (String(url).endsWith('/querybatch')
        ? { results: [{ vulns: [{ id: 'GHSA-public-1' }] }] }
        : { id: 'GHSA-public-1', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }) }));

    const purl = 'pkg:npm/utils@1.0.0';
    const installed = { type: 'library', name: 'utils', version: '1.0.0', purl, licenses: [{ license: { id: 'MIT' } }] };
    const own = { ...installed, licenses: [{ license: { name: 'UNLICENSED' } }], properties: [{ name: 'sbomix:localPath', value: 'packages/utils' }] };
    const push = async (app, components, vulnerabilities = []) => {
        const cyclonedx = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components, vulnerabilities };
        const client = await db.pool.connect();
        try {
            await client.query('BEGIN');
            const { sbomId, purlToCompId, appId } = await executeIngestTx(client, orgId, app, { version: '1', cyclonedx, stats: {} });
            await client.query('COMMIT');
            await osvEnrichAsync(orgId, components, purlToCompId, sbomId);
            const vulns = await appsRepo.getVulns(db, orgId, appId, { limit: 10, offset: 0 });
            const { rows: [counts] } = await db.query('SELECT component_count, vulnerability_count, critical_count FROM app_latest_sboms WHERE app_id = $1', [appId]);
            return [vulns.map((v) => v.osv_id), ...Object.values(counts)];
        } catch (e) {
            await client.query('ROLLBACK');
            throw e;
        } finally {
            client.release();
        }
    };
    const rows = async () => (await db.query('SELECT purl, license, is_own FROM components WHERE org_id = $1 ORDER BY is_own', [orgId])).rows;

    for (const round of [1, 2]) {
        assert.deepStrictEqual(await push('uses-public', [installed]), [['GHSA-public-1'], 1, 1, 1], `round ${round}`);
        assert.deepStrictEqual(await push('has-own', [own]), [[], 1, 0, 0], `round ${round}`);
        assert.deepStrictEqual(await rows(), [{ purl, license: 'MIT', is_own: false }, { purl, license: 'UNLICENSED', is_own: true }]);
    }
    // One app with both, in either order, has the public one.
    assert.deepStrictEqual(await push('has-both', [own, installed]), [['GHSA-public-1'], 1, 1, 1]);
    assert.deepStrictEqual(await push('has-both', [installed, own]), [['GHSA-public-1'], 1, 1, 1]);

    const found = await appsRepo.searchByCveOrOsv(db, orgId, 'GHSA-public-1', { limit: 10, offset: 0 });
    assert.deepStrictEqual(found.map((f) => f.app).sort(), ['has-both', 'uses-public']);
});

test('ingest: OSV results and KEV flags of several SBOMs with the same packages are stored at the same time', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { refreshKEV, applyKEVAfterIngest } = require('../src/api/services/kevService');
    const { osvEnrichAsync } = require('../src/api/services/postIngestAnalysis');
    t.mock.method(global, 'fetch', async (url, init) => ({ ok: true, json: async () => {
        if (String(url).includes('cisa-kev')) return { data: { vulnerabilities: [{ cveID: 'GHSA-parallel-1' }] } };
        if (String(url).endsWith('/querybatch')) return { results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: 'GHSA-parallel-1' }, { id: 'GHSA-parallel-2' }] })) };
        return { id: String(url).split('/').pop(), severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] };
    } }));

    const components = Array.from({ length: 400 }, (_, i) => ({ name: `p${i}`, version: '1.0.0', purl: `pkg:npm/p${i}@1.0.0` }));
    const { rows } = await db.query(
        `INSERT INTO components (org_id, purl, name, version, ecosystem)
         SELECT $1, t.purl, t.purl, '1.0.0', 'npm' FROM UNNEST($2::text[]) AS t(purl) RETURNING purl, id`,
        [orgId, components.map((c) => c.purl)]);
    const ids = new Map(rows.map((r) => [r.purl, r.id]));
    const { rows: [{ id: sbomId }] } = await db.query(
        `WITH app AS (INSERT INTO applications (org_id, name) VALUES ($1, 'parallel') RETURNING id)
         INSERT INTO sboms (app_id, org_id, version, cyclonedx) SELECT id, $1, '1', '{}' FROM app RETURNING id`, [orgId]);

    const logged = t.mock.method(console, 'error', () => {}).mock;   // all a failed KEV update does
    const hadKey = process.env.KATZILLA_API_KEY;
    process.env.KATZILLA_API_KEY = 'made-up';
    try {
        for (let round = 0; round < 6; round++) {
            // GHSA-parallel-1 has to get its flag, and GHSA-parallel-2 to lose it.
            await db.query(`UPDATE vulnerabilities SET kev = (osv_id = 'GHSA-parallel-2') WHERE org_id = $1`, [orgId]);
            const results = await Promise.allSettled([
                ...Array.from({ length: 6 }, (_, i) => osvEnrichAsync(orgId, i % 2 ? components : components.toReversed(), ids, sbomId)),
                applyKEVAfterIngest(orgId), refreshKEV(), applyKEVAfterIngest(orgId),
            ]);
            assert.deepStrictEqual([...results.filter((r) => r.reason).map((r) => r.reason.message), ...logged.calls.map((c) => c.arguments.join(' '))], [], `round ${round}`);
        }
        await refreshKEV();
        const { rows: counts } = await db.query('SELECT osv_id, kev, COUNT(*)::int AS n FROM vulnerabilities WHERE org_id = $1 GROUP BY 1, 2 ORDER BY 1', [orgId]);
        assert.deepStrictEqual(counts, [{ osv_id: 'GHSA-parallel-1', kev: true, n: 400 }, { osv_id: 'GHSA-parallel-2', kev: false, n: 400 }]);
    } finally {
        if (hadKey === undefined) delete process.env.KATZILLA_API_KEY; else process.env.KATZILLA_API_KEY = hadKey;
        await db.query(`DELETE FROM kev_catalog WHERE cve_id = 'GHSA-parallel-1'`);
    }
});

test('ingest: a row stored without a severity gets one from OSV, and a push without ratings keeps it', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const { osvEnrichAsync } = require('../src/api/services/postIngestAnalysis');

    const purl = 'pkg:npm/minimist@1.2.5';
    const cyclonedx = {
        bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
        components: [{ type: 'library', name: 'minimist', version: '1.2.5', purl }],
        vulnerabilities: [{ id: 'GHSA-sev-0001', affects: [{ ref: purl }] }],   // as the CLI sent them up to 2.2.0
    };
    const push = () => db.tx((client) => executeIngestTx(client, orgId, 'severity-app', {
        version: '1', commit: null, branch: null, cyclonedx, spdx: null, aibom: null,
        stats: { totalComponents: 1, vulnerabilities: 1, critical: 0, qualityScore: 0, ecosystems: ['npm'] },
    }));
    const row = async () => (await db.query(
        'SELECT severity, cvss_score::float, cve_id, title, fixed_version FROM vulnerabilities WHERE org_id = $1', [orgId])).rows;
    const full = [{ severity: 'CRITICAL', cvss_score: 9.8, cve_id: 'CVE-2021-44906', title: 'Prototype Pollution', fixed_version: '1.2.6' }];

    const { sbomId, purlToCompId } = await push();
    assert.deepStrictEqual(await row(), [{ severity: null, cvss_score: null, cve_id: null, title: null, fixed_version: null }]);

    const realFetch = global.fetch;
    global.fetch = async (url) => ({ ok: true, json: async () => (String(url).endsWith('/querybatch')
        ? { results: [{ vulns: [{ id: 'GHSA-sev-0001' }] }] }
        : { id: 'GHSA-sev-0001', aliases: ['CVE-2021-44906'], summary: 'Prototype Pollution',
            severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
            affected: [{ package: { name: 'minimist', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.6' }] }] }] }) });
    try {
        await osvEnrichAsync(orgId, cyclonedx.components, purlToCompId, sbomId);
    } finally {
        global.fetch = realFetch;
    }
    assert.deepStrictEqual(await row(), full);
    const { rows: [sbom] } = await db.query('SELECT critical_count FROM sboms WHERE id = $1', [sbomId]);
    assert.strictEqual(sbom.critical_count, 1);

    await push();
    assert.deepStrictEqual(await row(), full, 'a later push from an old CLI does not erase it');
});

test('ingest: AI summary columns come from the AI-BOM, not from client stats', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');

    const aibom = {
        components: [{ name: 'm', aiMetadata: { role: 'model-weights' } }, { name: 'f', aiMetadata: { role: 'framework' } }],
        threats: [{ id: 'AI-001', severity: 'CRITICAL' }, { id: 'AI-009', severity: 'HIGH' }],
        agentic: { boundaries: { leastAgencyScore: 40 } },
    };

    const client = await db.pool.connect();
    try {
        await client.query('BEGIN');
        const { sbomId } = await executeIngestTx(client, orgId, 'ai-summary-app', {
            version: '1.0.0', commit: null, branch: null,
            cyclonedx: { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [], vulnerabilities: [] },
            spdx: null, aibom,
            stats: { totalComponents: 0, vulnerabilities: 0, critical: 0, qualityScore: 0, ecosystems: [],
                     aiModels: 0, aiThreats: 0, aiCritical: 0, leastAgencyScore: 100 },
        });
        await client.query('COMMIT');

        const { rows: [s] } = await db.query(
            'SELECT ai_models, ai_threats, ai_critical, least_agency_score FROM sboms WHERE id = $1', [sbomId]);
        assert.deepStrictEqual(
            { ...s },
            { ai_models: 1, ai_threats: 2, ai_critical: 1, least_agency_score: 40 },
        );
    } catch (e) {
        await client.query('ROLLBACK');
        throw e;
    } finally {
        client.release();
    }
});

test('webhooks: an event is claimed once; a rolled-back claim can be retried; a concurrent duplicate is skipped', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { claimStripeEvent } = require('../src/api/routes/webhooks');
    const crypto = require('crypto');
    const event = { id: `evt_itest_${crypto.randomBytes(6).toString('hex')}`, type: 'customer.subscription.trial_will_end' };
    try {
        // A handler that fails rolls its claim back, so Stripe's retry runs it again.
        await assert.rejects(db.tx(async (client) => {
            assert.strictEqual(await claimStripeEvent(client, event), true);
            throw new Error('handler failed');
        }), /handler failed/);
        assert.strictEqual(await db.tx((client) => claimStripeEvent(client, event)), true);    // the retry
        assert.strictEqual(await db.tx((client) => claimStripeEvent(client, event)), false);   // a redelivery

        // Two deliveries at once: the second waits on the first's claim, then skips.
        const twin = { id: `evt_itest_${crypto.randomBytes(6).toString('hex')}`, type: event.type };
        const c1 = await db.pool.connect();
        const c2 = await db.pool.connect();
        try {
            await c1.query('BEGIN');
            await c2.query('BEGIN');
            assert.strictEqual(await claimStripeEvent(c1, twin), true);
            const second = claimStripeEvent(c2, twin);
            await c1.query('COMMIT');
            assert.strictEqual(await second, false);
            await c2.query('ROLLBACK');
        } finally {
            c1.release();
            c2.release();
        }
        await db.query('DELETE FROM stripe_events WHERE event_id = $1', [twin.id]);
    } finally {
        await db.query('DELETE FROM stripe_events WHERE event_id = $1', [event.id]);
    }
});

test('ingest route: a repeated purl is a 201, and the response reports what was stored', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/ingest'));
    const purl = 'pkg:npm/express@4.18.2';
    try {
        const { status, body } = await getJson(base, apiKey, '/api/v1/ingest', { method: 'POST', body: JSON.stringify({
            app: 'route-dup-app', version: '1.0',
            cyclonedx: { ...EMPTY_CDX,
                components: [
                    { type: 'library', name: 'express', version: '4.18.2', purl },
                    { type: 'library', name: 'express', version: '4.18.2', purl },
                    { type: 'library', name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15' },
                    { type: 'library', name: 'lodash', version: '4.17.19', purl: 'pkg:npm/lodash@4.17.19' },
                ],
                vulnerabilities: [
                    { id: 'GHSA-route-1', ratings: [{ severity: 'critical' }], affects: [{ ref: purl }] },
                    { id: 'GHSA-route-1', ratings: [{ severity: 'critical' }], affects: [{ ref: purl }] },
                    { affects: [{ ref: purl }] },
                    // One advisory on two versions counts twice, as the CLI counts it.
                    { id: 'GHSA-route-2', ratings: [{ severity: 'high' }], affects: [{ ref: 'pkg:npm/lodash@4.17.15' }] },
                    { id: 'GHSA-route-2', ratings: [{ severity: 'high' }], affects: [{ ref: 'pkg:npm/lodash@4.17.19' }] },
                ] },
            // The client claims numbers the AI-BOM does not support.
            stats: { totalComponents: 4, aiModels: 9, aiThreats: 9, aiCritical: 9, leastAgencyScore: 100 },
            aibom: { components: [{ aiMetadata: { role: 'model-weights' } }], threats: [{ severity: 'HIGH' }],
                     agentic: { boundaries: { leastAgencyScore: 35 } } },
        }) });
        assert.strictEqual(status, 201);
        assert.deepStrictEqual(
            { aiModels: body.aiModels, aiThreats: body.aiThreats, aiCritical: body.aiCritical, leastAgencyScore: body.leastAgencyScore },
            { aiModels: 1, aiThreats: 1, aiCritical: 0, leastAgencyScore: 35 });
        const { rows: [s] } = await db.query(
            'SELECT component_count, vulnerability_count, critical_count FROM sboms WHERE id = $1', [body.sbomId]);
        assert.deepStrictEqual({ ...s }, { component_count: 3, vulnerability_count: 3, critical_count: 1 });
    } finally {
        server.close();
    }
});

test('ingest route: AI reports in an old form are refused, with what to do', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/ingest'));
    try {
        const { status, body } = await getJson(base, apiKey, '/api/v1/ingest', { method: 'POST', body: JSON.stringify({
            app: 'old-form-app', version: '1.0',
            cyclonedx: { ...EMPTY_CDX, metadata: { tools: { components: [{ type: 'application', name: 'sbomix', version: '2.4.0' }] } },
                components: [{ type: 'data', name: 'https://h.example.com/set?t=FAKE', version: '1', purl: 'pkg:generic/x@1' }] },
        }) });
        assert.strictEqual(status, 400);
        assert.match(body.error, /Update sbomix/);
        assert.strictEqual((await db.query("SELECT count(*)::int AS n FROM applications WHERE name = 'old-form-app'")).rows[0].n, 0);
    } finally {
        server.close();
    }
});

test('ingest route: an SBOM that lists vulnerabilities without ratings is rated from OSV', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/ingest'));
    const purl = 'pkg:npm/minimist@1.2.5';
    const realFetch = global.fetch;
    global.fetch = async (url, init) => {
        const u = String(url);
        if (!u.startsWith('https://api.osv.dev/')) return realFetch(url, init);
        return { ok: true, json: async () => (u.endsWith('/querybatch')
            ? { results: [{ vulns: [{ id: 'GHSA-unrated-1' }] }] }
            : { id: 'GHSA-unrated-1', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }) };
    };
    try {
        const { status, body } = await getJson(base, apiKey, '/api/v1/ingest', { method: 'POST', body: JSON.stringify({
            app: 'unrated-app', version: '1.0',
            cyclonedx: { ...EMPTY_CDX,
                components: [{ type: 'library', name: 'minimist', version: '1.2.5', purl }],
                vulnerabilities: [{ id: 'GHSA-unrated-1', affects: [{ ref: purl }] }] },
            stats: { totalComponents: 1 },
        }) });
        assert.strictEqual(status, 201);
        // The rating happens after the response.
        const critical = async () => (await db.query('SELECT critical_count FROM sboms WHERE id = $1', [body.sbomId])).rows[0].critical_count;
        for (let i = 0; i < 50 && await critical() === 0; i++) await new Promise((r) => setTimeout(r, 40));
        assert.strictEqual(await critical(), 1);
    } finally {
        global.fetch = realFetch;
        server.close();
    }
});

test('ingest: duplicate app name reuses same app row', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');

    const base = {
        cyclonedx: { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
                     components: [], vulnerabilities: [] },
        spdx: null, aibom: null,
        stats: { totalComponents: 0, vulnerabilities: 0, critical: 0,
                 qualityScore: 0, ecosystems: [] },
    };

    const c1 = await db.pool.connect();
    const c2 = await db.pool.connect();
    let appId1, appId2;
    try {
        await c1.query('BEGIN');
        ({ appId: appId1 } = await executeIngestTx(c1, orgId, 'same-app', { ...base, version: '1.0' }));
        await c1.query('COMMIT');

        await c2.query('BEGIN');
        ({ appId: appId2 } = await executeIngestTx(c2, orgId, 'same-app', { ...base, version: '2.0' }));
        await c2.query('COMMIT');
    } catch (e) {
        await c1.query('ROLLBACK').catch(() => {});
        await c2.query('ROLLBACK').catch(() => {});
        throw e;
    } finally {
        c1.release();
        c2.release();
    }

    assert.strictEqual(appId1, appId2, 'same app name reuses same app row');
});

// ── Agent Trust Report (server-side, from stored SBOM data) ──────────────────

test('agent-trust-report: repo layer round-trips a real ingested SBOM into a working report', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const appsRepo  = require('../src/api/repositories/appsRepo');
    const sbomsRepo = require('../src/api/repositories/sbomsRepo');
    const { buildAgentTrustReport, renderAgentTrustReportHTML } = require('../src/agentTrustReport');

    const cyclonedx = {
        bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
        metadata: { component: { purl: 'app-atr-test' } },
        components: [
            { type: 'library', name: 'ethers', version: '6.13.0', purl: 'pkg:npm/ethers@6.13.0', hashes: [] },
        ],
        dependencies: [{ ref: 'app-atr-test', dependsOn: ['pkg:npm/ethers@6.13.0'] }],
        vulnerabilities: [],
    };
    const aibom = {
        schemaVersion: '1.0',
        summary: { aiModels: 0, apiProviders: 0, frameworks: 0, mcpServers: 1, leastAgencyScore: 70, criticalThreats: 0, highThreats: 1 },
        threats: [{ id: 'AI-010', severity: 'MEDIUM' }],
        agentic: {
            mcpServers: [{
                name: 'filesystem', transport: 'stdio', requiresAuth: false,
                authority: { shellAccess: false, unpinnedSource: true, dangerFlags: false, broadFilesystem: true },
                sourceFile: 'mcp.json',
                command: '/usr/bin/npx', args: ['--key', 'FAKE'],   // as sent by older CLI versions
            }, { name: 'remote', command: '(remote)', args: [], url: 'https://user:FAKE@mcp.example.com/FAKE?key=FAKE' }],
            prompts: [],
            boundaries: { toolServers: 1, leastAgencyScore: 70 },
        },
    };

    const client = await db.pool.connect();
    let sbomId;
    try {
        await client.query('BEGIN');
        ({ sbomId } = await executeIngestTx(client, orgId, 'atr-test-app', {
            version: '1.0.0', commit: 'deadbee', branch: 'main',
            cyclonedx, spdx: null, aibom,
            stats: { totalComponents: 1, vulnerabilities: 0, critical: 0, qualityScore: 80, ecosystems: ['npm'] },
        }));
        await client.query('COMMIT');
    } catch (e) {
        await client.query('ROLLBACK');
        throw e;
    } finally {
        client.release();
    }

    const sbomRow = await appsRepo.getLatestSbomForAgentTrustReport(db, orgId, 'atr-test-app');
    assert.ok(sbomRow, 'sbom row found');
    assert.strictEqual(sbomRow.id, sbomId);
    assert.deepStrictEqual(sbomRow.ecosystems, ['npm']);
    assert.strictEqual(typeof sbomRow.cyclonedx, 'object', 'cyclonedx stored/retrieved as object, not string');
    assert.strictEqual(typeof sbomRow.aibom, 'object', 'aibom stored/retrieved as object, not string');
    assert.strictEqual(sbomRow.aibom.agentic.mcpServers[0].name, 'filesystem');
    assert.deepStrictEqual(sbomRow.aibom.agentic.mcpServers.map((s) => [s.command, s.url, 'args' in s]),
        [['npx', null, false], ['(remote)', 'https://mcp.example.com', false]]);
    assert.doesNotMatch(JSON.stringify(sbomRow.aibom), /FAKE/);

    const components = await sbomsRepo.getComponents(db, sbomId, orgId);
    assert.strictEqual(components.length, 1);
    assert.strictEqual(components[0].name, 'ethers');

    // Mirror the route's mapping (src/api/routes/apps.js toAgentTrustPipelineResult)
    const summary = sbomRow.aibom.summary;
    const pipelineResult = {
        cyclonedx: sbomRow.cyclonedx,
        aiBom: sbomRow.aibom,
        components,
        stats: {
            ecosystems: sbomRow.ecosystems,
            aiModels: summary.aiModels, aiApiProviders: summary.apiProviders, aiFrameworks: summary.frameworks,
            aiThreats: sbomRow.aibom.threats.length, aiCritical: summary.criticalThreats, aiHigh: summary.highThreats,
        },
    };

    const report = buildAgentTrustReport(pipelineResult, { name: 'atr-test-app', version: sbomRow.version, commitSha: sbomRow.commit_sha });

    assert.strictEqual(report.signingSurface.detected, true);
    assert.strictEqual(report.signingSurface.matches[0].name, 'ethers');
    assert.strictEqual(report.signingSurface.envScanPerformed, false, 'no filesystem access server-side');
    assert.strictEqual(report.mcpToolSurface.serverCount, 2);
    assert.strictEqual(report.mcpToolSurface.servers[0].name, 'filesystem');
    assert.strictEqual(report.execSummary.leastAgencyScore, 70);
    assert.ok(report.integrity.manifestSha256.match(/^[0-9a-f]{64}$/));

    const html = renderAgentTrustReportHTML(report);
    assert.match(html, /ethers/);
    assert.match(html, /filesystem/);
    assert.match(html, /Env file scan not performed/, 'HTML must not imply a clean env scan that never ran');
});

// ── API key auth: legacy org keys ─────────────────────────────────────────────

async function authStatus(apiKey) {
    const { requireScope } = require('../src/api/middleware/auth');
    let status = 200;
    const res = { status(s) { status = s; return this; }, json() { return this; }, setHeader() {} };
    await requireScope('org:admin')({ headers: { authorization: `Bearer ${apiKey}` } }, res, () => {});
    return status;
}

test('auth: legacy org key works until its api_keys row is revoked', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';
    const { orgId, apiKey } = await createTestOrg();
    assert.strictEqual(await authStatus(apiKey), 200, 'legacy-only key accepted');

    // migrate_007 backfill, then revoke the key from the dashboard path
    const fs = require('node:fs');
    await db.query(fs.readFileSync(require('node:path').join(__dirname, '../deploy/migrate_007_legacy_keys.sql'), 'utf8'));
    const { rows: [k] } = await db.query('SELECT id FROM api_keys WHERE org_id = $1', [orgId]);
    assert.ok(k, 'backfill listed the legacy key');
    assert.strictEqual(await authStatus(apiKey), 200, 'listed key accepted');

    const keysRepo = require('../src/api/repositories/keysRepo');
    assert.ok(await keysRepo.revokeKey(db, orgId, k.id));
    assert.strictEqual(await authStatus(apiKey), 401, 'revoked key refused');
});

test('vex: a CI ingest key cannot write or delete VEX statements', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';
    const { orgId } = await createTestOrg();
    const { generateApiKey, hashApiKey } = require('../src/api/middleware/auth');
    const keysRepo = require('../src/api/repositories/keysRepo');
    const ingestKey = generateApiKey();
    await keysRepo.createKey(db, orgId, 'ci', hashApiKey(ingestKey), ['sbom:ingest', 'sbom:read']);

    const express = require('../src/api/node_modules/express');
    const app = express();
    app.use(express.json());
    app.use(require('../src/api/routes/vex'));
    const server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    const base = `http://127.0.0.1:${server.address().port}`;
    const headers = { authorization: `Bearer ${ingestKey}`, 'content-type': 'application/json' };
    try {
        const post = await fetch(`${base}/api/v1/vex`, { method: 'POST', headers, body: JSON.stringify({
            component_id: '00000000-0000-0000-0000-000000000000', osv_id: 'GHSA-test', status: 'not_affected',
            justification: 'component_not_present',
        }) });
        assert.strictEqual(post.status, 403);
        const del = await fetch(`${base}/api/v1/vex/00000000-0000-0000-0000-000000000000`, { method: 'DELETE', headers });
        assert.strictEqual(del.status, 403);
        const list = await fetch(`${base}/api/v1/vex`, { headers });
        assert.strictEqual(list.status, 200, 'reading stays allowed');
    } finally {
        server.close();
    }
});

test('download: an app name cannot add parameters to Content-Disposition', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';
    const { orgId, apiKey } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const evil = 'x"; filename*=UTF-8\'\'r.html; a="';
    const client = await db.pool.connect();
    try {
        await client.query('BEGIN');
        await executeIngestTx(client, orgId, evil, {
            version: '1.0.0', commit: null, branch: null, spdx: null, aibom: null,
            cyclonedx: { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [] },
            stats: { totalComponents: 0, vulnerabilities: 0, critical: 0, qualityScore: 0, ecosystems: [] },
        });
        await client.query('COMMIT');
    } finally {
        client.release();
    }

    const express = require('../src/api/node_modules/express');
    const app = express();
    app.use(require('../src/api/routes/apps'));
    const server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    try {
        const r = await fetch(`http://127.0.0.1:${server.address().port}/api/v1/apps/${encodeURIComponent(evil)}/sbom/download`,
            { headers: { authorization: `Bearer ${apiKey}` } });
        assert.strictEqual(r.status, 200);
        const cd = r.headers.get('content-disposition');
        // The whole name, quotes escaped, stays inside the one quoted filename value.
        assert.match(cd, /^attachment; filename="x\\"; filename\*=UTF-8''r\.html; a=\\"-sbom\.cdx\.json"$/);
    } finally {
        server.close();
    }
});

// ── Plan limits under concurrency (S-08) ─────────────────────────────────────
// New test orgs resolve to the free plan: 1 app, 50 scans a month.

async function routeServer(router) {
    const express = require('../src/api/node_modules/express');
    const app = express();
    app.use(express.json());
    app.use(router);
    const server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    return { server, base: `http://127.0.0.1:${server.address().port}` };
}

const EMPTY_CDX = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [] };

function postIngest(base, apiKey, appName) {
    return fetch(`${base}/api/v1/ingest`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ app: appName, version: '1.0', cyclonedx: EMPTY_CDX }),
    }).then((r) => r.status);
}

function countStatuses(statuses) {
    return statuses.reduce((m, s) => ({ ...m, [s]: (m[s] || 0) + 1 }), {});
}

test('plan limits: parallel ingests of new apps cannot pass the app limit', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/ingest'));
    try {
        const statuses = await Promise.all(
            Array.from({ length: 10 }, (_, i) => postIngest(base, apiKey, `race-app-${i}`))
        );
        assert.deepStrictEqual(countStatuses(statuses), { 201: 1, 402: 9 });
        const { rows: [c] } = await db.query('SELECT COUNT(*)::int AS n FROM applications WHERE org_id = $1', [orgId]);
        assert.strictEqual(c.n, 1);
    } finally {
        server.close();
    }
});

test('plan limits: parallel ingests cannot pass the monthly scan limit', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    for (let i = 0; i < 49; i++) {
        await db.tx((c) => executeIngestTx(c, orgId, 'monthly-app', { version: `0.${i}`, cyclonedx: EMPTY_CDX }));
    }
    const { server, base } = await routeServer(require('../src/api/routes/ingest'));
    try {
        const statuses = await Promise.all(
            Array.from({ length: 10 }, () => postIngest(base, apiKey, 'monthly-app'))
        );
        assert.deepStrictEqual(countStatuses(statuses), { 201: 1, 402: 9 });
        const { rows: [c] } = await db.query('SELECT COUNT(*)::int AS n FROM sboms WHERE org_id = $1', [orgId]);
        assert.strictEqual(c.n, 50);
    } finally {
        server.close();
    }
});

test('plan limits: the hosted-scan ingest step enforces the app limit', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId } = await createTestOrg();
    const { executeIngestTx, PlanLimitError } = require('../src/api/services/ingestService');
    await db.tx((c) => executeIngestTx(c, orgId, 'owner/first', { version: '1', cyclonedx: EMPTY_CDX }));
    await assert.rejects(
        db.tx((c) => executeIngestTx(c, orgId, 'owner/second', { version: '1', cyclonedx: EMPTY_CDX })),
        (err) => err instanceof PlanLimitError && /up to 1 app\b/.test(err.message)
    );
    // An existing app is not a new app.
    await db.tx((c) => executeIngestTx(c, orgId, 'owner/first', { version: '2', cyclonedx: EMPTY_CDX }));
});

test('plan limits: parallel hosted scans cannot pass the monthly or active-scan limits', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/scans'));
    const post = (i) => fetch(`${base}/api/v1/scan`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ repo: `sbomix-test/race-${i}` }),
    }).then((r) => r.status);
    try {
        // Active-scan cap of 2.
        let statuses = await Promise.all(Array.from({ length: 8 }, (_, i) => post(i)));
        assert.deepStrictEqual(countStatuses(statuses), { 202: 2, 429: 6 });

        // Monthly cap: 49 finished jobs this month leave room for one more.
        await db.query(`UPDATE scan_jobs SET status = 'done' WHERE org_id = $1`, [orgId]);
        await db.query(
            `INSERT INTO scan_jobs (org_id, repo, status, timeout_at)
             SELECT $1, 'sbomix-test/seed', 'done', NOW() FROM generate_series(1, 47)`, [orgId]
        );
        statuses = await Promise.all(Array.from({ length: 8 }, (_, i) => post(100 + i)));
        assert.deepStrictEqual(countStatuses(statuses), { 202: 1, 402: 7 });
    } finally {
        server.close();
    }
});

// ── Input caps and paged lists (S-15) ────────────────────────────────────────

function getJson(base, apiKey, path, init = {}) {
    return fetch(base + path, {
        ...init,
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json', ...(init.headers || {}) },
    }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
}

async function orgWithComponents(n) {
    const { orgId, apiKey } = await createTestOrg();
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const components = Array.from({ length: n }, (_, i) => ({
        type: 'library', name: `p${i}`, version: '1.0.0', purl: `pkg:npm/p${i}@1.0.0`,
    }));
    await db.tx((c) => executeIngestTx(c, orgId, 'paged-app', {
        version: '1', cyclonedx: { ...EMPTY_CDX, components },
    }));
    const { rows } = await db.query(`SELECT id FROM components WHERE org_id = $1 ORDER BY name`, [orgId]);
    return { orgId, apiKey, componentIds: rows.map((r) => r.id) };
}

test('lists: components page with limit and offset, and bad paging is a 400', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey } = await orgWithComponents(5);
    const { server, base } = await routeServer(require('../src/api/routes/apps'));
    try {
        let r = await getJson(base, apiKey, '/api/v1/apps/paged-app/components?limit=2');
        assert.strictEqual(r.status, 200);
        assert.strictEqual(r.body.components.length, 2);
        assert.strictEqual(r.body.next_offset, 2);

        r = await getJson(base, apiKey, '/api/v1/apps/paged-app/components?limit=2&offset=4');
        assert.strictEqual(r.body.components.length, 1);
        assert.strictEqual(r.body.next_offset, null);

        r = await getJson(base, apiKey, '/api/v1/apps/paged-app/components');
        assert.strictEqual(r.body.components.length, 5, 'default page holds everything under 1000');
        assert.strictEqual(r.body.next_offset, null);

        for (const q of ['limit=0', 'limit=1001', 'offset=-1', 'limit=abc']) {
            assert.strictEqual((await getJson(base, apiKey, `/api/v1/apps/paged-app/vulns?${q}`)).status, 400, q);
        }
    } finally {
        server.close();
    }
});

test('search: a repeated or overlong id is a 400', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/apps'));
    try {
        assert.strictEqual((await getJson(base, apiKey, '/api/v1/search?cve=CVE-1&cve=CVE-2')).status, 400);
        assert.strictEqual((await getJson(base, apiKey, `/api/v1/search?cve=${'x'.repeat(201)}`)).status, 400);
        const ok = await getJson(base, apiKey, '/api/v1/search?cve=CVE-2099-0001');
        assert.strictEqual(ok.status, 200);
        assert.strictEqual(ok.body.next_offset, null);
    } finally {
        server.close();
    }
});

test('vex: caps on osv_id, impact_statement and ids, and a paged list', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey, componentIds } = await orgWithComponents(3);
    const { server, base } = await routeServer(require('../src/api/routes/vex'));
    const post = (body) => getJson(base, apiKey, '/api/v1/vex', { method: 'POST', body: JSON.stringify(body) });
    const ok = { component_id: componentIds[0], osv_id: 'GHSA-cap-test', status: 'under_investigation' };
    try {
        assert.strictEqual((await post({ ...ok, osv_id: 'G'.repeat(201) })).status, 400);
        assert.strictEqual((await post({ ...ok, impact_statement: 'x'.repeat(2001) })).status, 400);
        assert.strictEqual((await post({ ...ok, component_id: 'not-a-uuid' })).status, 400);
        assert.strictEqual((await post({ ...ok, impact_statement: 'x'.repeat(2000) })).status, 201);

        for (const id of componentIds.slice(1)) assert.strictEqual((await post({ ...ok, component_id: id })).status, 201);

        const page = await getJson(base, apiKey, '/api/v1/vex?limit=2');
        assert.strictEqual(page.body.statements.length, 2);
        assert.strictEqual(page.body.next_offset, 2);
        assert.strictEqual((await getJson(base, apiKey, '/api/v1/vex?component_id=not-a-uuid')).status, 400);
        assert.strictEqual((await getJson(base, apiKey, '/api/v1/vex?osv_id=a&osv_id=b')).status, 400);
    } finally {
        server.close();
    }
});

test('scan: a ref git would read as an option, or not a branch name, is a 400 before anything is queued', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/scans'));
    const post = (body) => getJson(base, apiKey, '/api/v1/scan', { method: 'POST', body: JSON.stringify(body) });
    try {
        for (const ref of ['--upload-pack=touch /tmp/x', '-u', 'a..b', 'has space', 'a:b']) {
            assert.strictEqual((await post({ repo: 'sbomix-test/ok', ref })).status, 400, `ref ${ref}`);
        }
        for (const repo of ['sbomix-test/ok@--upload-pack=x', 'https://github.com/sbomix-test/ok/tree/-x']) {
            assert.strictEqual((await post({ repo })).status, 400, `repo ${repo}`);
        }
        const { rows: [c] } = await db.query('SELECT COUNT(*)::int AS n FROM scan_jobs WHERE org_id = $1', [orgId]);
        assert.strictEqual(c.n, 0);
    } finally {
        server.close();
    }
});

test('scan: overlong repo or ref is a 400 before anything is queued', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/scans'));
    const post = (body) => getJson(base, apiKey, '/api/v1/scan', { method: 'POST', body: JSON.stringify(body) });
    try {
        assert.strictEqual((await post({ repo: `sbomix-test/${'r'.repeat(300)}` })).status, 400);
        assert.strictEqual((await post({ repo: 'sbomix-test/ok', ref: 'b'.repeat(251) })).status, 400);
        assert.strictEqual((await post({ repo: 'sbomix-test/ok', ref: 42 })).status, 400);
        const { rows: [c] } = await db.query('SELECT COUNT(*)::int AS n FROM scan_jobs WHERE org_id = $1', [orgId]);
        assert.strictEqual(c.n, 0);
    } finally {
        server.close();
    }
});

// ── Email verification tokens (S-16) ─────────────────────────────────────────

// The answer comes before the mail, so a test has to wait for it.
async function firstMail(sent) {
    for (let i = 0; !sent.length && i < 500; i++) await new Promise((r) => setTimeout(r, 10));
    assert.strictEqual(sent.length, 1);
    return sent[0];
}

test('registration: the verification token is stored as an HMAC, and the emailed link still works', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const crypto = require('crypto');
    const emailService = require('../src/api/services/emailService');
    const realSend = emailService.sendEmail;
    const sent = [];
    emailService.sendEmail = async (m) => { sent.push(m); };
    // Required after the stub: registration.js copies sendEmail when it loads.
    const { server, base } = await routeServer(require('../src/api/routes/registration'));
    const email = `integration-test-verify-${crypto.randomBytes(6).toString('hex')}@sbomix.test`;
    try {
        const reg = await fetch(`${base}/api/v1/register`, {
            method: 'POST', headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ email, orgName: 'Verify Test Org' }),
        });
        assert.strictEqual(reg.status, 200);
        const token = (await firstMail(sent)).html.match(/\/verify\?token=([0-9a-f]{64})/)[1];

        const { rows: [row] } = await db.query('SELECT token FROM email_verifications WHERE email = $1', [email]);
        assert.notStrictEqual(row.token, token, 'the emailed token is not stored');
        assert.match(row.token, /^[0-9a-f]{64}$/);

        const fromDb = await fetch(`${base}/verify?token=${row.token}`);
        assert.strictEqual(fromDb.status, 410, 'the stored value is not a working link');

        // Opening the link creates nothing; the button on the page does.
        const orgCount = async () =>
            (await db.query('SELECT COUNT(*)::int AS n FROM organizations WHERE email = $1', [email])).rows[0].n;
        const opened = await fetch(`${base}/verify?token=${token}`);
        assert.strictEqual(opened.status, 200);
        const nonce = ((await opened.text()).match(/name="confirm" value="([0-9a-f]{32})"/) || [])[1];
        assert.strictEqual(await orgCount(), 0, 'opening the link creates no org');

        const ok = await fetch(`${base}/verify`, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `__Host-sbomix_verify=${nonce}` },
            body: new URLSearchParams({ token, confirm: nonce }).toString(),
        });
        assert.strictEqual(ok.status, 200);
        assert.match(await ok.text(), /Email verified/);
        assert.strictEqual(await orgCount(), 1);

        assert.strictEqual((await fetch(`${base}/verify?token=${token}`)).status, 410, 'one use only');
        assert.strictEqual((await fetch(`${base}/verify?token=not-hex`)).status, 400);
    } finally {
        emailService.sendEmail = realSend;
        server.close();
        await db.query('DELETE FROM email_verifications WHERE email = $1', [email]);
    }
});

// ── Key recovery (S-17) ──────────────────────────────────────────────────────

test('resend-key: emails a sign-in link and creates no API key', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const emailService = require('../src/api/services/emailService');
    const { peekLoginToken } = require('../src/api/services/sessionService');
    const realSend = emailService.sendEmail;
    const sent = [];
    emailService.sendEmail = async (m) => { sent.push(m); };
    // registration.js copies sendEmail when it loads, and an earlier test may
    // have loaded it with its own stub, so load a fresh copy.
    delete require.cache[require.resolve('../src/api/routes/registration')];
    const { server, base } = await routeServer(require('../src/api/routes/registration'));
    const { orgId } = await createTestOrg();
    const { rows: [{ email }] } = await db.query('SELECT email FROM organizations WHERE id = $1', [orgId]);
    const keyCount = async () =>
        (await db.query('SELECT COUNT(*)::int AS n FROM api_keys WHERE org_id = $1', [orgId])).rows[0].n;
    const resend = (e) => fetch(`${base}/api/v1/resend-key`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: e }),
    }).then(async (r) => ({ status: r.status, body: await r.json() }));
    try {
        const before = await keyCount();
        const r = await resend(email);
        assert.strictEqual(r.status, 200);
        await firstMail(sent);
        assert.strictEqual(await keyCount(), before, 'no key is created');

        assert.strictEqual(sent.length, 1);
        assert.doesNotMatch(sent[0].html, /[0-9a-f]{64}/, 'no API key in the email');
        const token = sent[0].html.match(/\/auth\?token=([0-9a-f]{40})/)[1];
        assert.ok(await peekLoginToken(token), 'the emailed link is a working sign-in link');

        const unknown = await resend(`nobody-${orgId}@sbomix.test`);
        assert.strictEqual(unknown.status, 200);
        assert.strictEqual(unknown.body.message, r.body.message, 'same answer for an unknown email');
        assert.strictEqual(sent.length, 1, 'nothing sent for an unknown email');
    } finally {
        emailService.sendEmail = realSend;
        server.close();
        delete require.cache[require.resolve('../src/api/routes/registration')];
    }
});

// ── API key expiry (S-18) ────────────────────────────────────────────────────

async function keyServer() {
    const { orgId, apiKey } = await createTestOrg();
    const { server, base } = await routeServer(require('../src/api/routes/keys'));
    const call = (path, init = {}, key = apiKey) => fetch(base + path, {
        ...init, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    }).then(async (r) => ({ status: r.status, headers: r.headers, body: await r.json().catch(() => null) }));
    return { orgId, server, call };
}

function insertKey(orgId, expiresSql) {
    const crypto = require('crypto');
    const key = crypto.randomBytes(32).toString('hex');
    const hash = crypto.createHmac('sha256', process.env.HMAC_SECRET || 'test-secret').update(key).digest('hex');
    return db.query(
        `INSERT INTO api_keys (org_id, name, key_hash, scopes, expires_at) VALUES ($1, 'k', $2, '{org:admin}', ${expiresSql})`,
        [orgId, hash],
    ).then(() => ({ key, hash }));
}

test('key expiry: new keys default to 365 days; 30, null and bad values', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { server, call } = await keyServer();
    const days = (iso) => Math.round((new Date(iso) - Date.now()) / 86400000);
    const create = (extra) => call('/api/v1/keys', { method: 'POST', body: JSON.stringify({ name: 'ci', scopes: ['sbom:ingest'], ...extra }) });
    try {
        const dflt = await create({});
        assert.strictEqual(dflt.status, 201);
        assert.strictEqual(days(dflt.body.expires_at), 365);
        assert.strictEqual(days((await create({ expires_in_days: 30 })).body.expires_at), 30);
        const never = await create({ expires_in_days: null });
        assert.strictEqual(never.status, 201);
        assert.strictEqual(never.body.expires_at, null);
        for (const bad of [0, 731, 2.5, '30', 'never', -1]) {
            assert.strictEqual((await create({ expires_in_days: bad })).status, 400, String(bad));
        }
        const list = await call('/api/v1/keys');
        const listed = list.body.keys.find((k) => k.id === never.body.id);
        assert.ok(listed && 'expires_at' in listed && listed.expires_at === null);
        assert.ok(list.body.keys.some((k) => k.id === dflt.body.id && days(k.expires_at) === 365));
    } finally {
        server.close();
    }
});

test('key expiry: an expired key is a 401 that names the date, and the old org-key path cannot revive it', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, server, call } = await keyServer();
    try {
        const { key } = await insertKey(orgId, `'2026-01-02T03:04:05Z'`);
        const r = await call('/api/v1/me', {}, key);
        assert.strictEqual(r.status, 401);
        assert.match(r.body.error, /^API key expired on 2026-01-02/);
        assert.strictEqual(r.body.expired_at, '2026-01-02T03:04:05Z');

        // Same hash stored as the org's legacy key: still refused.
        const legacy = await insertKey(orgId, `NOW() - INTERVAL '1 day'`);
        await db.query('UPDATE organizations SET api_key = $1 WHERE id = $2', [legacy.hash, orgId]);
        const r2 = await call('/api/v1/me', {}, legacy.key);
        assert.strictEqual(r2.status, 401);
        assert.match(r2.body.error, /^API key expired/);
    } finally {
        server.close();
    }
});

test('key expiry: responses carry SBOMix-Key-Expires, "never" for keys without a date', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, server, call } = await keyServer();
    try {
        const soon = await insertKey(orgId, `'2099-05-06T07:08:09.5Z'`);
        const r = await call('/api/v1/me', {}, soon.key);
        assert.strictEqual(r.status, 200);
        assert.strictEqual(r.headers.get('sbomix-key-expires'), '2099-05-06T07:08:09Z');

        const forever = await insertKey(orgId, 'NULL');
        assert.strictEqual((await call('/api/v1/me', {}, forever.key)).headers.get('sbomix-key-expires'), 'never');
    } finally {
        server.close();
    }
});

// Three apps with the same two packages: one critical and one low finding on the
// first, one high on the second.
async function sharedFindings() {
    const { orgId, apiKey } = await createTestOrg();
    await db.query(`UPDATE organizations SET plan = 'team', subscription_status = 'active' WHERE id = $1`, [orgId]);
    const { executeIngestTx } = require('../src/api/services/ingestService');
    const [shared, other] = ['pkg:npm/shared@1.0.0', 'pkg:npm/other@1.0.0'];
    const sboms = [];
    for (const app of ['one', 'two', 'three']) {
        const { sbomId } = await db.tx((c) => executeIngestTx(c, orgId, app, { version: '1', cyclonedx: {
            ...EMPTY_CDX,
            components: [
                { type: 'library', name: 'shared', version: '1.0.0', purl: shared },
                { type: 'library', name: 'other',  version: '1.0.0', purl: other },
            ],
            vulnerabilities: [
                { id: 'GHSA-low',  ratings: [{ severity: 'low' }],      affects: [{ ref: shared }] },
                { id: 'GHSA-crit', ratings: [{ severity: 'critical' }], affects: [{ ref: shared }] },
                { id: 'GHSA-high', ratings: [{ severity: 'high' }],     affects: [{ ref: other }] },
            ] } }));
        sboms.push(sbomId);
    }
    const notAffected = (osvId) => db.query(
        `INSERT INTO vex_statements (org_id, component_id, osv_id, status, justification)
         SELECT $1, id, $2, 'not_affected', 'vulnerable_code_not_present' FROM components WHERE org_id = $1 AND purl = $3`,
        [orgId, osvId, shared]);
    return { orgId, apiKey, sboms, notAffected };
}

test('report: a finding shared by three apps counts once, one marked not affected not at all', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey, notAffected } = await sharedFindings();
    const { server, base } = await routeServer(require('../src/api/routes/apps'));
    const summary = async () => (await getJson(base, apiKey, '/api/v1/report')).body.summary;
    try {
        const all = { total_apps: '3', unique_components: '2', total_vulnerabilities: '3', critical: '1', high: '1' };
        assert.deepStrictEqual(await summary(), all);
        await notAffected('GHSA-crit');
        assert.deepStrictEqual(await summary(), { ...all, total_vulnerabilities: '2', critical: '0' });
    } finally {
        server.close();
    }
});

test('components: max_severity is the worst open finding; AI explain gets the worst first', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { orgId, apiKey, notAffected } = await sharedFindings();
    const { server, base } = await routeServer(require('../src/api/routes/apps'));
    const appsRepo = require('../src/api/repositories/appsRepo');
    const worst = async () => Object.fromEntries((await getJson(base, apiKey, '/api/v1/apps/one/components')).body.components
        .map((c) => [c.name, c.max_severity]));
    try {
        assert.deepStrictEqual(await worst(), { shared: 'CRITICAL', other: 'HIGH' });
        const { id } = await appsRepo.findByName(db, orgId, 'one');
        assert.deepStrictEqual((await appsRepo.getVulnsForExplain(db, orgId, id)).map((v) => v.severity), ['CRITICAL', 'HIGH', 'LOW']);

        await notAffected('GHSA-crit');
        assert.deepStrictEqual(await worst(), { shared: 'LOW', other: 'HIGH' });
        await db.query(`UPDATE vulnerabilities SET severity = 'INFO' WHERE org_id = $1 AND osv_id = 'GHSA-low'`, [orgId]);
        assert.deepStrictEqual(await worst(), { shared: 'INFO', other: 'HIGH' });
        await notAffected('GHSA-low');
        assert.deepStrictEqual(await worst(), { shared: null, other: 'HIGH' });
    } finally {
        server.close();
    }
});

test('diff: from and to must be SBOMs of the app in the URL', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { apiKey, sboms: [one, two, three] } = await sharedFindings();
    const { server, base } = await routeServer(require('../src/api/routes/apps'));
    const diff = async (from, to) => (await getJson(base, apiKey, `/api/v1/apps/one/diff?from=${from}&to=${to}`)).status;
    try {
        assert.strictEqual(await diff(one, one), 200);
        assert.strictEqual(await diff(one, two), 404);
        assert.strictEqual(await diff(two, one), 404);
        assert.strictEqual(await diff(two, three), 404);
    } finally {
        server.close();
    }
});
