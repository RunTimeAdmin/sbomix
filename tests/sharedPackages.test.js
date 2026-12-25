'use strict';

// A package that several lock files list, or one lock file lists in several places, is
// one package: in the summary, in the counts and in both SBOM formats.

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { generateFromDirectory } = require('../src/pipeline');

const realFetch = global.fetch;
let dir;

beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-shared-'));
    // Every log4j-core has one critical advisory, nothing else has any.
    global.fetch = async (url, opts) => {
        const body = String(url).endsWith('/querybatch')
            ? { results: JSON.parse(opts.body).queries.map((q) => (q.package.name.endsWith('log4j-core') ? { vulns: [{ id: 'GHSA-x' }] } : {})) }
            : { id: 'GHSA-x', database_specific: { severity: 'CRITICAL' } };
        return { ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) };
    };
});
afterEach(() => {
    global.fetch = realFetch;
    fs.rmSync(dir, { recursive: true, force: true });
});

const scan = () => generateFromDirectory(dir, { licenses: false, docker: false, aibom: false });
function write(file, content) {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), typeof content === 'string' ? content : JSON.stringify(content));
}
const pom = (scope) => `<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version>${scope ? `<scope>${scope}</scope>` : ''}</dependency></dependencies></project>`;

test('modules that share a package count it once', async () => {
    for (const name of ['a', 'b', 'c']) write(`${name}/pom.xml`, pom());
    const { stats, cyclonedx, spdx } = await scan();
    assert.deepEqual([stats.totalComponents, stats.vulnerabilities, stats.critical], [1, 1, 1]);
    assert.deepEqual([cyclonedx.components.length, cyclonedx.vulnerabilities.length, spdx.packages.length], [1, 1, 1]);
    assert.equal(stats.licenseCompliance.unknown.length, 1);
});

test('the strongest scope wins, whatever the order', async () => {
    for (const [first, second, expected] of [['test', '', undefined], ['', 'test', undefined], ['test', 'provided', 'excluded']]) {
        write('a/pom.xml', pom(first));
        write('b/pom.xml', pom(second));
        assert.equal((await scan()).cyclonedx.components[0].scope, expected, `${first} and ${second}`);
    }
    const extra = `<project><profiles><profile>${pom().replace(/<\/?project>/g, '')}</profile></profiles></project>`;
    write('a/pom.xml', pom('test'));
    write('b/pom.xml', extra);
    assert.equal((await scan()).cyclonedx.components[0].scope, 'optional');
});

test('one package-lock.json with the same package in two places', async () => {
    write('package-lock.json', {
        lockfileVersion: 3,
        packages: {
            '': { name: 'demo', version: '1.0.0' },
            'node_modules/a': { version: '1.0.0', dev: true, dependencies: { shared: '^1.0.0' } },
            'node_modules/a/node_modules/shared': { version: '1.0.0', dev: true },
            'node_modules/b': { version: '1.0.0', dependencies: { shared: '^1.0.0' } },
            'node_modules/b/node_modules/shared': { version: '1.0.0', license: 'MIT', integrity: 'sha512-AAAA' },
            'node_modules/shared': { version: '2.0.0' },
        },
    });
    const { stats, cyclonedx } = await scan();
    const shared = cyclonedx.components.find((c) => c.purl === 'pkg:npm/shared@1.0.0');
    assert.equal(stats.totalComponents, cyclonedx.components.length);
    assert.equal(shared.scope, undefined, 'b ships it');
    assert.equal(shared.licenses[0].license.id, 'MIT', 'only the second entry has a license');
    assert.equal(shared.hashes.length, 1);
});

test('the dependencies of a shared package are those it has in every module', async () => {
    for (const [name, leaf] of [['a', '1.0.0'], ['b', '1.1.0']]) {
        write(`${name}/package-lock.json`, {
            lockfileVersion: 3,
            packages: { '': {}, 'node_modules/shared': { version: '1.0.0', dependencies: { leaf: '^1.0.0', same: '1' } }, 'node_modules/leaf': { version: leaf }, 'node_modules/same': { version: '1.0.0' } },
        });
    }
    const { cyclonedx } = await scan();
    const ref = cyclonedx.components.find((c) => c.purl === 'pkg:npm/shared@1.0.0')['bom-ref'];
    assert.deepEqual(cyclonedx.dependencies.find((d) => d.ref === ref).dependsOn, ['pkg:npm/leaf@1.0.0', 'pkg:npm/same@1.0.0', 'pkg:npm/leaf@1.1.0']);
});

test('the total is the number of entries in the SBOM, prompt files included', async () => {
    write('requirements.txt', 'flask==3.0.0\n');
    for (const name of ['a', 'b']) write(`${name}/prompts/system.md`, `You are assistant ${name}. Answer the question.`);
    const { stats, cyclonedx } = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false });
    assert.deepEqual([stats.totalComponents, cyclonedx.components.length], [2, 2]);
});

test('different versions stay apart, and an unread part still counts', async () => {
    write('a/requirements.txt', 'flask==3.0.0\nrequests\n');
    write('b/requirements.txt', 'flask==3.0.1\nrequests\n-r missing.txt\n');
    const { stats, cyclonedx } = await scan();
    assert.deepEqual(cyclonedx.components.map((c) => c.purl).sort(),
        ['pkg:pypi/flask@3.0.0', 'pkg:pypi/flask@3.0.1', 'pkg:pypi/requests@unknown', 'pkg:pypi/unknown@unknown']);
    assert.deepEqual([stats.totalComponents, stats.vulnDataIncomplete], [4, true]);
});

test('a package listed many times takes no longer than many packages', async () => {
    const packages = { '': { name: 'demo', version: '1.0.0' } };
    for (let i = 0; i < 20_000; i++) {
        packages[`node_modules/p${i}/node_modules/same`] = { version: '1.0.0', dependencies: { [`d${i}`]: '1' } };
        packages[`node_modules/d${i}`] = { version: '1.0.0' };
    }
    write('package-lock.json', { lockfileVersion: 3, packages });
    const start = Date.now();
    const { components } = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false, format: 'spdx' });
    assert.equal(components.length, 20_001);
    assert.equal(components.find((c) => c.name === 'same').dependsOn.length, 20_000);
    assert.ok(Date.now() - start < 10_000, `${Date.now() - start} ms`);
});
