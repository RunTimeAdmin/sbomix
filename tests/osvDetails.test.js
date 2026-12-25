'use strict';

// OSV's batch query answers with advisory ids only. The severity, CVSS score, CVE
// alias and fix versions come from each advisory's own record.

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { enrichWithOSV, cvss3Score } = require('../src/osv');
const { generateCycloneDX } = require('../src/generators/cyclonedx');

const V3_CRITICAL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const fixed = (name, version, ecosystem = 'npm', type = 'SEMVER') =>
    ({ package: { name, ecosystem }, ranges: [{ type, events: [{ introduced: '0' }, { fixed: version }] }] });

const RECORDS = {
    'GHSA-crit': {
        aliases: ['CVE-2021-44906'], summary: 'Prototype Pollution',
        severity: [{ type: 'CVSS_V3', score: V3_CRITICAL }], database_specific: { severity: 'CRITICAL' },
        affected: [fixed('other', '9.9.9'), fixed('pkg', '0.2.4'), fixed('pkg', '1.10.0'), fixed('pkg', '1.2.6'),
            fixed('pkg', 'abc123', 'npm', 'GIT'), fixed('pkg', '1.2.7', 'PyPI')],
    },
    'GHSA-v4only': { severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N' }], database_specific: { severity: 'MODERATE' } },
    'GO-none': { aliases: ['GHSA-crit'] },
};
// Not in the default answer; a test asks for these by package name.
const EXTRA = {
    'GHSA-ownhigher': { severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N' }], database_specific: { severity: 'CRITICAL' } },
    'MAL-2025-46969': { summary: 'Malicious code in chalk (npm)' },
    'odd-null': null,
    'odd-severity': { severity: [null] },
    'odd-affected': { summary: 'still read', affected: [null, { package: { ecosystem: 'npm' } }, { package: { name: 'odd', ecosystem: 'npm' }, ranges: null }] },
};
const HITS = { chalk: ['MAL-2025-46969'], gmsm: ['GHSA-ownhigher'], odd: ['odd-null', 'odd-severity', 'odd-affected'] };

const realFetch = global.fetch;
const realWarn  = console.warn;
let calls, warnings, failures, batches;
beforeEach(() => {
    calls = []; warnings = []; failures = {}; batches = 0;
    console.warn = (m) => warnings.push(m);
    global.fetch = async (url, init) => {
        const u = String(url);
        if (u.endsWith('/v1/querybatch')) {
            const { queries } = JSON.parse(init.body);
            batches++;
            // As OSV does: one query it can't take fails the whole batch.
            if (queries.some((q) => q.package.name.startsWith('refused'))) return { ok: false, status: 500 };
            return { ok: true, json: async () => ({ results: queries.map((q) => {
                if (q.package.name === 'paged') return q.page_token ? { vulns: [{ id: 'GHSA-crit' }] } : { vulns: [{ id: 'GO-none' }], next_page_token: 'p2' };
                return { vulns: (HITS[q.package.name] || Object.keys(RECORDS)).map((id) => ({ id, modified: 'x' })) };
            }) }) };
        }
        const id = u.split('/v1/vulns/')[1];
        calls.push(id);
        if (failures[id]-- > 0) return { ok: false, status: 503 };
        return { ok: true, json: async () => (id in EXTRA ? EXTRA[id] : { id, ...RECORDS[id] }) };
    };
});
afterEach(() => { global.fetch = realFetch; console.warn = realWarn; });

const pkg = (name = 'pkg', version = '1.2.5') => ({ name, version, ecosystem: 'npm', purl: `pkg:npm/${name}@${version}` });

test('severity, score, CVE alias and fix version come from the advisory record', async () => {
    const comp = pkg();
    await enrichWithOSV([comp]);
    const [crit, v4, none] = comp.vulnerabilities;
    assert.deepEqual([crit.severity, crit.cvss, crit.aliases, crit.summary], ['CRITICAL', 9.8, ['CVE-2021-44906'], 'Prototype Pollution']);
    assert.deepEqual(crit.fixedIn, ['1.2.6', '1.10.0'], 'this package only, newer than installed, nearest first');
    assert.deepEqual([v4.severity, v4.cvss], ['MEDIUM', null], 'no v3 score: the rating the advisory gives itself');
    assert.deepEqual([none.severity, none.cvss], ['UNKNOWN', null]);
    assert.deepEqual(warnings, []);
});

test('each advisory is fetched once, however many packages have it', async () => {
    const comps = [pkg('pkg'), pkg('b'), pkg('c')];
    await enrichWithOSV(comps);
    assert.deepEqual(calls.sort(), Object.keys(RECORDS).sort());
    assert.ok(comps.every((c) => c.vulnerabilities[0].severity === 'CRITICAL'));
});

test('a failed record is tried again, and one that stays missing is reported', async () => {
    failures = { 'GHSA-crit': 1, 'GO-none': 2 };
    const comp = pkg();
    await enrichWithOSV([comp]);
    assert.equal(comp.vulnerabilities[0].severity, 'CRITICAL');
    assert.equal(comp.vulnerabilities.length, 3, 'the advisory itself is still listed');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /1 of 3 advisories.*severity is unknown/);
});

test('one package OSV refuses does not hide the others', async () => {
    const comps = [...Array(40).keys()].map((i) => pkg(`p${i}`));
    comps.splice(7, 0, pkg('refused'));
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: true });
    assert.equal(comps.filter((c) => c.vulnerabilities[0]?.severity === 'CRITICAL').length, 40);
    assert.deepEqual(comps[7].vulnerabilities, []);
    assert.match(warnings.join(), /could not look up 1 package\b.*500/);
});

test('when OSV is down, it gives up soon and says the result is incomplete', async () => {
    const comps = [...Array(1000).keys()].map((i) => pkg(`refused${i}`));
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: true });
    assert.ok(batches < 200, `${batches} requests`);
    assert.match(warnings.join(), /could not look up 1000 packages/);
});

test('further pages of a long answer are read', async () => {
    const comp = pkg('paged');
    assert.deepEqual(await enrichWithOSV([comp]), { incomplete: false });
    assert.deepEqual(comp.vulnerabilities.map((v) => v.id), ['GO-none', 'GHSA-crit']);
});

test('the higher of the v3 score and the advisory\'s own rating counts, and malware is critical', async () => {
    const comps = [pkg('gmsm'), pkg('chalk', '5.6.1')];
    await enrichWithOSV(comps);
    assert.deepEqual(comps.map((c) => [c.vulnerabilities[0].severity, c.vulnerabilities[0].cvss]), [['CRITICAL', 7.5], ['CRITICAL', null]]);
});

test('a record in an unexpected shape loses its details, not the scan', async () => {
    const comps = [pkg('odd', '1.0.0'), pkg()];
    await enrichWithOSV(comps);
    assert.deepEqual(comps[0].vulnerabilities.map((v) => [v.id, v.severity, v.summary]),
        [['odd-null', 'UNKNOWN', ''], ['odd-severity', 'UNKNOWN', ''], ['odd-affected', 'UNKNOWN', 'still read']]);
    assert.equal(comps[1].vulnerabilities[0].severity, 'CRITICAL');
});

test('the CycloneDX rating carries the severity, with a score only when there is one', async () => {
    const comp = pkg();
    await enrichWithOSV([comp]);
    const ratings = generateCycloneDX([{ licenses: [], hashes: [], dependsOn: [], ...comp }], { name: 'a', version: '1' })
        .vulnerabilities.map((v) => v.ratings);
    assert.deepEqual(ratings, [
        [{ severity: 'critical', score: 9.8, method: 'CVSSv3' }],
        [{ severity: 'medium' }],
        undefined,
    ]);
});

// Scores published by NVD or in the CVSS v3.1 specification's examples.
test('CVSS v3 base scores', () => {
    for (const [vector, score] of [
        [V3_CRITICAL, 9.8],                                                    // CVE-2021-44906
        ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10],                  // CVE-2021-44228
        ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],                 // CVE-2020-11022
        ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N', 6.4],                 // CVE-2013-0375
        ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5],                 // CVE-2014-0160
        ['CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],                 // CVE-2016-5195
        ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', 0],
        ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O', 9.8],        // temporal metrics don't change the base score
        ['CVSS:3.1/AV:N/AC:L', null], ['CVSS:4.0/AV:N', null], ['', null], [undefined, null],
    ]) assert.equal(cvss3Score(vector), score, vector);
});

test('the CLI summary counts the critical one, which is what the Action gate reads', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-crit-'));
    try {
        fs.writeFileSync(path.join(tmp, 'package-lock.json'), JSON.stringify({ name: 'a', lockfileVersion: 3,
            packages: { '': { name: 'a' }, 'node_modules/pkg': { version: '1.2.5' } } }));
        fs.writeFileSync(path.join(tmp, 'fetch.js'), `const R = ${JSON.stringify(RECORDS)};
            global.fetch = async (u) => ({ ok: true, json: async () => String(u).endsWith('querybatch')
                ? { results: [{ vulns: Object.keys(R).map((id) => ({ id })) }] } : R[String(u).split('/vulns/')[1]] });`);
        const r = spawnSync(process.execPath, ['--require', path.join(tmp, 'fetch.js'), path.join(__dirname, '..', 'bin', 'sbomix.js'),
            tmp, '--no-licenses', '--json', '--out', path.join(tmp, 'out')], { encoding: 'utf8' });
        const { vulnerabilities, critical, vulnDataIncomplete } = JSON.parse(r.stdout);
        assert.deepEqual({ vulnerabilities, critical, vulnDataIncomplete }, { vulnerabilities: 3, critical: 1, vulnDataIncomplete: false });
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
