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
const { cvss4Score } = require('../src/cvss4');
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
const V4_CRITICAL = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X';
EXTRA['PYSEC-v4'] = { severity: [{ type: 'CVSS_V4', score: V4_CRITICAL }] };
EXTRA['GHSA-log4shell'] = { severity: [{ type: 'CVSS_V3', score: V3_CRITICAL }], affected: [fixed('org.apache.logging.log4j:log4j-core', '2.15.0', 'Maven', 'ECOSYSTEM')] };
EXTRA['GHSA-gem'] = { affected: [fixed('nokogiri', '1.16.5', 'RubyGems', 'ECOSYSTEM'), fixed('nokogiri', '1.17.0', 'RubyGems', 'ECOSYSTEM')] };
EXTRA['GHSA-nuget'] = { affected: [fixed('Newtonsoft.Json', '13.0.1', 'NuGet', 'ECOSYSTEM')] };
const HITS = { v4only: ['PYSEC-v4'], 'org.apache.logging.log4j:log4j-core': ['GHSA-log4shell'], nokogiri: ['GHSA-gem'], 'newtonsoft.json': ['GHSA-nuget'], chalk: ['MAL-2025-46969'], gmsm: ['GHSA-ownhigher'], odd: ['odd-null', 'odd-severity', 'odd-affected'] };

const realFetch = global.fetch;
const realWarn  = console.warn;
let calls, warnings, failures, batches, asked;
beforeEach(() => {
    calls = []; warnings = []; failures = {}; batches = 0; asked = [];
    console.warn = (m) => warnings.push(m);
    global.fetch = async (url, init) => {
        const u = String(url);
        if (u.endsWith('/v1/querybatch')) {
            const { queries } = JSON.parse(init.body);
            batches++;
            asked.push(...queries);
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
        return { ok: true, json: async () => (EXTRA[id] === null ? null : { id, ...RECORDS[id], ...EXTRA[id] }) };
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

test('every ecosystem is looked up, by the name and version OSV knows', async () => {
    const comp = (ecosystem, name, version) => ({ ecosystem, name, version });
    const comps = [
        comp('maven', 'org.apache.logging.log4j/log4j-core', '2.14.1'),
        comp('gem', 'nokogiri', '1.16.5-x86_64-linux-gnu'),
        comp('nuget', 'newtonsoft.json', '12.0.1'),
        comp('composer', 'guzzlehttp/guzzle', '6.5.0'),
        comp('pub', 'http', '0.13.0'),
        comp('swift', 'github.com/apple/swift-nio-http2', '1.19.0'),
    ];
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: false });
    assert.deepEqual(asked.map((q) => [q.package.ecosystem, q.package.name, q.version]), [
        ['Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'],
        ['RubyGems', 'nokogiri', '1.16.5'],
        ['NuGet', 'newtonsoft.json', '12.0.1'],
        ['Packagist', 'guzzlehttp/guzzle', '6.5.0'],
        ['Pub', 'http', '0.13.0'],
        ['SwiftURL', 'github.com/apple/swift-nio-http2', '1.19.0'],
    ]);
    assert.deepEqual([comps[0].vulnerabilities[0].severity, comps[0].vulnerabilities[0].fixedIn], ['CRITICAL', ['2.15.0']]);
    assert.deepEqual(comps[1].vulnerabilities[0].fixedIn, ['1.17.0'], 'the platform is not part of a gem version');
    assert.deepEqual(comps[2].vulnerabilities[0].fixedIn, ['13.0.1'], 'NuGet names ignore case');
});

test('a name OSV would refuse is left out of the batch and reported', async () => {
    const junk  = [...Array(60).keys()].map((i) => pkg('refused' + 'x'.repeat(1500) + i));
    const comps = [...junk, pkg(''), pkg('broken\ud800'), pkg()];
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: true });
    assert.equal(comps.at(-1).vulnerabilities[0].severity, 'CRITICAL');
    assert.equal(batches, 1);
    assert.match(warnings.join(), /62 packages were not checked/);
});

test('without an exact version there is nothing to look up, and the result says so', async () => {
    // OSV answers these with advisories that may not apply.
    const vague = ['', '*', 'unknown', 'latest', 'dev-main', 'dev-2.x', '[1.0,2.0)', '>=2.0', '1.*', '${log4j.version}', '(devel)', 'git+https://github.com/a/b.git#1a2b3c'];
    const comps = [...vague.map((v) => pkg('pkg', v)), { ecosystem: 'composer', name: 'drupal/core', version: '8.x-dev' }];
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: true });
    assert.deepEqual([asked, comps.flatMap((c) => c.vulnerabilities)], [[], []]);
    const exact = ['1.2.5', 'v1.2.5', '31.0-jre', 'r09', '2.0-SNAPSHOT', '1!2.0+local', 'v0.0.0-20200622213623-75b288015ac9', 'v2.0.0+incompatible', 7];
    assert.deepEqual(await enrichWithOSV(exact.map((v) => pkg('pkg', v))), { incomplete: false });
    assert.deepEqual(asked.map((q) => q.version), exact.map(String));
});

test('a name that is not text does not stop the others', async () => {
    const comps = [{ ...pkg(), name: 5 }, { ...pkg(), name: undefined }, pkg()];
    assert.deepEqual(await enrichWithOSV(comps), { incomplete: true });
    assert.equal(comps[2].vulnerabilities[0].severity, 'CRITICAL');
});

test('an advisory with only a CVSS v4 score is rated by it', async () => {
    const comp = pkg('v4only');
    await enrichWithOSV([comp]);
    assert.deepEqual([comp.vulnerabilities[0].severity, comp.vulnerabilities[0].cvss], ['CRITICAL', null]);
});

test('CVSS v4 base scores match FIRST\'s calculator', () => {
    const score = (v) => cvss4Score(`CVSS:4.0/${v}`);
    assert.equal(cvss4Score(V4_CRITICAL), 9.3);
    assert.equal(score('AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H'), 10);
    assert.equal(score('AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), 8.7);
    assert.equal(score('AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N'), 1);
    assert.equal(score('AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N'), 0);
    for (const bad of [undefined, null, 5, '', 'CVSS:4.0/AV:N', V3_CRITICAL, V4_CRITICAL.replace('VC:H', 'VC:')]) assert.equal(cvss4Score(bad), null);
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
            const record = (id) => ({ id, ...R[id] });
            global.fetch = async (u) => ({ ok: true, json: async () => String(u).endsWith('querybatch')
                ? { results: [{ vulns: Object.keys(R).map((id) => ({ id })) }] } : record(String(u).split('/vulns/')[1]) });`);
        const r = spawnSync(process.execPath, ['--require', path.join(tmp, 'fetch.js'), path.join(__dirname, '..', 'bin', 'sbomix.js'),
            tmp, '--no-licenses', '--json', '--out', path.join(tmp, 'out')], { encoding: 'utf8' });
        const { vulnerabilities, critical, vulnDataIncomplete } = JSON.parse(r.stdout);
        assert.deepEqual({ vulnerabilities, critical, vulnDataIncomplete }, { vulnerabilities: 3, critical: 1, vulnDataIncomplete: false });
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
