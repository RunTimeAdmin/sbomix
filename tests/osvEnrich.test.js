'use strict';

// Post-ingest OSV enrichment must not send the same (component, advisory) twice in
// one upsert: Postgres rejects that (SQLSTATE 21000), and the fire-and-forget caller
// then drops the whole enrichment. A purl repeated in the SBOM is the usual cause.

const { test, after } = require('node:test');
const assert = require('node:assert/strict');

const osv = require('../src/osv');
const seen = [];
osv.enrichWithOSV = async (components) => {   // before postIngestAnalysis destructures it
    seen.push(components.map((c) => c.purl));
    for (const c of components) {
        c.vulnerabilities = [
            { id: 'GHSA-aaaa', severity: 'CRITICAL', cvss: '9.8', aliases: ['CVE-2025-0001'] },
            { id: 'GHSA-aaaa', severity: 'CRITICAL', cvss: '9.8', aliases: ['CVE-2025-0001'] },   // repeated by the feed
        ];
    }
};
const db = require('../src/api/db');
const queries = [];
db.query = async (sql, params) => { queries.push({ sql, params }); return { rows: [], rowCount: 0 }; };
const { osvEnrichAsync } = require('../src/api/services/postIngestAnalysis');

after(() => db.pool.end().catch(() => {}));

test('a repeated purl is enriched once and each (component, advisory) is upserted once', async () => {
    const purl = 'pkg:npm/express@4.18.2';
    await osvEnrichAsync('org-1', [
        { name: 'express', version: '4.18.2', purl },
        { name: 'express', version: '4.18.2', purl },
    ], new Map([[purl, 'comp-1']]), 'sbom-1');

    assert.deepEqual(seen.at(-1), [purl], 'OSV queried once per purl');
    const ins = queries.find((q) => /INSERT INTO vulnerabilities/.test(q.sql));
    assert.ok(ins, 'no vulnerability upsert');
    const pairs = ins.params[1].map((compId, i) => `${compId}:${ins.params[2][i]}`);
    assert.deepEqual(pairs, ['comp-1:GHSA-aaaa']);
});
