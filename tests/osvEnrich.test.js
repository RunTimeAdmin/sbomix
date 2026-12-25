'use strict';

// Post-ingest OSV enrichment must not send the same (component, advisory) twice in
// one upsert: Postgres rejects that (SQLSTATE 21000), and the fire-and-forget caller
// then drops the whole enrichment. A purl repeated in the SBOM is the usual cause.

const { test, after } = require('node:test');
const assert = require('node:assert/strict');

const osv = require('../src/osv');
const seen = [], names = [];
let answer;   // a test can set its own vulnerabilities
osv.enrichWithOSV = async (components) => {   // before postIngestAnalysis destructures it
    seen.push(components.map((c) => c.purl));
    names.push(components.map((c) => c.name));
    if (answer) return components.forEach((c) => { c.vulnerabilities = answer; });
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

test("the project's own packages are not looked up", async () => {
    const comp = (name, properties) => ({ name, version: '1.0.0', purl: `pkg:npm/${name}@1.0.0`, properties });
    await osvEnrichAsync('org-1', [
        comp('own', [{ name: 'sbomix:localPath', value: 'packages/own' }]),
        comp('a', [{ name: 'cdx:npm:package:path', value: 'node_modules/a' }]), comp('b', 'sbomix:localPath'), comp('c', [null]), comp('d'),
    ], new Map(), 'sbom-1');
    assert.deepEqual(names.at(-1), ['a', 'b', 'c', 'd']);

    // Joined from two projects, and one installs the public package of that name.
    await osvEnrichAsync('org-1', [comp('own', [{ name: 'sbomix:localPath', value: 'own' }]), null, comp('own')], new Map(), 'sbom-1');
    assert.deepEqual(names.at(-1), ['own']);
});

test('a huge result is stored in parts, critical ones first, up to a limit', async () => {
    answer = [...Array(1000).keys()].map((i) => ({ id: `GHSA-${i}`, severity: i === 999 ? 'CRITICAL' : 'LOW', cvss: null, aliases: [] }));
    const comps = [...Array(100).keys()].map((i) => ({ name: `p${i}`, version: '1.0.0', purl: `pkg:npm/p${i}@1.0.0` }));
    queries.length = 0;
    const warn = console.warn, warnings = [];
    console.warn = (m) => warnings.push(m);
    try {
        await osvEnrichAsync('org-1', comps, new Map(comps.map((c) => [c.purl, `id-${c.name}`])), 'sbom-1');
    } finally {
        console.warn = warn;
        answer = undefined;
    }
    const inserts = queries.filter((q) => /INSERT INTO vulnerabilities/.test(q.sql)).map((q) => q.params);
    assert.ok(inserts.length > 1 && inserts.every((p) => p[1].length <= 5000), 'more than 5,000 rows in one insert');
    assert.equal(inserts.reduce((n, p) => n + p[1].length, 0), 50_000);
    assert.equal(inserts.flatMap((p) => p[4]).filter((s) => s === 'CRITICAL').length, 100, 'a critical one was dropped');
    assert.match(warnings.join(), /50000 of 100000/);
    assert.equal(queries.filter((q) => /UPDATE sboms/.test(q.sql)).length, 1);
});

test('a component with a CycloneDX group is looked up by its full name', async () => {
    const purl = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1';
    await osvEnrichAsync('org-1', [{ group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1', purl }], new Map([[purl, 'c']]), 's');
    assert.deepEqual(names.at(-1), ['org.apache.logging.log4j/log4j-core']);
});

test('the counts match the stored rows when a later part fails', async () => {
    answer = [...Array(6000).keys()].map((i) => ({ id: `GHSA-${i}`, severity: 'LOW', cvss: null, aliases: [] }));
    const purl = 'pkg:npm/p@1.0.0', query = db.query;
    let inserts = 0;
    queries.length = 0;
    db.query = async (sql, params) => {
        if (/INSERT INTO vulnerabilities/.test(sql) && ++inserts === 2) throw new Error('connection lost');
        return query(sql, params);
    };
    try {
        await assert.rejects(osvEnrichAsync('org-1', [{ name: 'p', version: '1.0.0', purl }], new Map([[purl, 'c']]), 'sbom-1'), /connection lost/);
    } finally {
        db.query = query;
        answer = undefined;
    }
    assert.equal(queries.filter((q) => /UPDATE sboms/.test(q.sql)).length, 1);
});
