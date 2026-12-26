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
            'node_modules/b/node_modules/shared': { version: '1.0.0', license: 'MIT', integrity: `sha512-${'A'.repeat(86)}==` },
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

test('names that look alike in a purl stay two packages', async () => {
    global.fetch = async (url, opts) => ({ ok: true, json: async () => (String(url).endsWith('/querybatch')
        ? { results: JSON.parse(opts.body).queries.map((q) => (q.package.name === '@babel/traverse' ? { vulns: [{ id: 'GHSA-x' }] } : {})) }
        : { id: 'GHSA-x', database_specific: { severity: 'CRITICAL' } }) });
    write('package-lock.json', {
        lockfileVersion: 3,
        packages: {
            '': {},
            'node_modules/a': { version: '1.0.0', optional: true, resolved: 'https://example.invalid/%2540babel%252Ftraverse/-/%2540babel%252Ftraverse-7.23.0.tgz' },
            'node_modules/@babel/traverse': { version: '7.23.0' },
        },
    });
    const { stats, cyclonedx } = await scan();
    assert.deepEqual(cyclonedx.components.map((c) => c.purl).sort(), ['pkg:npm/%2540babel%252Ftraverse@7.23.0', 'pkg:npm/%40babel%2Ftraverse@7.23.0', 'pkg:npm/a@1.0.0']);
    assert.deepEqual([stats.critical, cyclonedx.vulnerabilities.length], [1, 1]);
});

test('an AI package is found under either spelling', async () => {
    for (const [a, b] of [['google_generativeai', 'google-generativeai'], ['google-generativeai', 'google_generativeai'], ['Google_GenerativeAI', 'flask']]) {
        write('a/requirements.txt', `${a}==0.8.3\n`);
        write('b/requirements.txt', `${b}==0.8.3\n`);
        const { stats } = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false });
        assert.equal(stats.aiApiProviders, 1, `${a} and ${b}`);
    }
});

test('a known license wins over a placeholder', async () => {
    for (const [first, second, expected] of [['UNKNOWN', 'GPL-3.0', 1], ['GPL-3.0', 'UNKNOWN', 1], ['UNKNOWN', undefined, 0]]) {
        for (const [name, license] of [['a', first], ['b', second]]) write(`${name}/package-lock.json`, { lockfileVersion: 3, packages: { '': {}, 'node_modules/x': { version: '1.0.0', license } } });
        const { licenseCompliance } = (await scan()).stats;
        assert.equal(licenseCompliance.forbidden.length + licenseCompliance.restricted.length, expected, `${first} and ${second}`);
    }
});

const scopes = async () => Object.fromEntries((await scan()).cyclonedx.components.map((c) => [c.purl.replace('pkg:npm/', ''), c.scope ?? 'required']));

test('an entry with two names has the scope of the entry', async () => {
    write('package-lock.json', { lockfileVersion: 3, packages: { '': {}, 'node_modules/x': { version: '1.0.0', dev: true, resolved: 'https://registry.npmjs.org/y/-/y-1.0.0.tgz' } } });
    assert.deepEqual(await scopes(), { 'y@1.0.0': 'excluded', 'x@1.0.0': 'excluded' });
});

test("an npm project's own packages are not looked up as public ones of the same name", async () => {
    const own = { 'packages/log': { name: 'log4j-core', version: '1.0.0' }, 'node_modules/log4j-core': { link: true, resolved: 'packages/log' } };
    write('package-lock.json', { lockfileVersion: 3, packages: { '': {}, ...own } });
    const asked = [];
    const { fetch } = global;
    global.fetch = (url, opts) => { asked.push(`${url} ${opts?.body || ''}`); return fetch(url, opts); };
    const both = () => generateFromDirectory(dir, { docker: false, aibom: false });
    let { stats, cyclonedx } = await both();
    assert.deepEqual([stats.totalComponents, stats.vulnerabilities, stats.vulnDataIncomplete, asked.length], [1, 0, false, 0]);
    assert.deepEqual(cyclonedx.components[0].properties, [{ name: 'sbomix:localPath', value: 'packages/log' }]);

    // Another module installs the public one.
    write('other/package-lock.json', { lockfileVersion: 3, packages: { 'node_modules/log4j-core': { version: '1.0.0' } } });
    ({ stats, cyclonedx } = await both());
    assert.deepEqual([stats.totalComponents, stats.vulnerabilities], [1, 1]);
    assert.equal(cyclonedx.components[0].properties, undefined);
});

test('a pnpm workspace: what one part ships is not excluded', async () => {
    const entry = '{resolution: {integrity: sha512-AA==}}';
    write('pnpm-lock.yaml', `lockfileVersion: '9.0'
importers:
  packages/a:
    dependencies:
      lodash: {specifier: 4, version: 4.17.21}
      express: {specifier: 4, version: 4.18.2(peer@1.0.0(debug@4.3.4))}
      cjs: {specifier: 'npm:real@1', version: real@1.0.0}
  packages/b:
    devDependencies:
      lodash: {specifier: 4, version: 4.17.21}
      debug: {specifier: 4, version: 4.3.4}
      fsevents: {specifier: 2, version: 2.3.3}
      real: {specifier: 1, version: 1.0.0}
      eslint: {specifier: 8, version: 8.0.0}
      constructor: {specifier: 1, version: constructor}
packages:
  lodash@4.17.21: ${entry}
  express@4.18.2: ${entry}
  debug@4.3.4: ${entry}
  peer@1.0.0: ${entry}
  fsevents@2.3.3: ${entry}
  real@1.0.0: ${entry}
  eslint@8.0.0: ${entry}
snapshots:
  express@4.18.2(peer@1.0.0(debug@4.3.4)):
    dependencies: {peer: 1.0.0(debug@4.3.4), odd: constructor, number: 1, none: null}
    optionalDependencies: {fsevents: 2.3.3}
  peer@1.0.0(debug@4.3.4):
    dependencies: {debug: 4.3.4}
`);
    const all = await scopes();
    assert.deepEqual(Object.keys(all).filter((name) => all[name] !== 'required'), ['eslint@8.0.0']);
    assert.equal(all['eslint@8.0.0'], 'excluded');
});

test('pnpm 5 to 8: no `dev` field means shipped and tested with', async () => {
    write('pnpm-lock.yaml', `lockfileVersion: '6.0'
importers:
  a:
    dependencies:
      both: {specifier: 1, version: 1.0.0(peer@2.0.0(leaf@3.0.0))}
  b:
    devDependencies:
      both: {specifier: 1, version: 1.0.0(peer@2.0.0(leaf@3.0.0))}
      leaf: {specifier: 3, version: 3.0.0}
      tool: {specifier: 1, version: 1.0.0}
packages:
  /both@1.0.0(peer@2.0.0(leaf@3.0.0)):
    resolution: {integrity: sha512-AA==}
    dependencies: {leaf: 3.0.0}
  /leaf@3.0.0:
    resolution: {integrity: sha512-AA==}
  /tool@1.0.0:
    resolution: {integrity: sha512-AA==}
    dev: true
`);
    assert.deepEqual(await scopes(), { 'both@1.0.0': 'required', 'leaf@3.0.0': 'required', 'tool@1.0.0': 'excluded' });
    write('pnpm-lock.yaml', "lockfileVersion: 5.4\ndependencies:\n  both: 1.0.0\ndevDependencies:\n  both: 1.0.0\n  tool: 1.0.0\npackages:\n  /both/1.0.0:\n    resolution: {integrity: sha512-AA==}\n  /tool/1.0.0:\n    resolution: {integrity: sha512-AA==}\n");
    assert.deepEqual(await scopes(), { 'both@1.0.0': 'required', 'tool@1.0.0': 'excluded' });
});

test('pnpm: what a package from git or another registry needs ships too', async () => {
    const sri = 'resolution: {integrity: sha512-AA==}';
    const v6 = (key) => `lockfileVersion: '6.0'
dependencies:
  gitlib: {specifier: x, version: ${key}}
devDependencies:
  debug: {specifier: 4, version: 4.3.4(react@18.0.0)}
packages:
  ${key}:
    ${sri}
    name: gitlib
    version: 1.0.0
    dependencies: {debug: 4.3.4(react@18.0.0)}
    dev: false
  /debug@4.3.4(react@18.0.0):
    ${sri}
`;
    const files = {
        'v9, git': `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      gitlib: {specifier: x, version: https://codeload.github.com/o/gitlib/tar.gz/abc}
    devDependencies:
      debug: {specifier: 4, version: 4.3.4(react@18.0.0)}
packages:
  gitlib@https://codeload.github.com/o/gitlib/tar.gz/abc: {resolution: {tarball: https://codeload.github.com/o/gitlib/tar.gz/abc}, version: 1.0.0}
  debug@4.3.4: {${sri}}
snapshots:
  gitlib@https://codeload.github.com/o/gitlib/tar.gz/abc:
    dependencies: {debug: 4.3.4(react@18.0.0)}
  debug@4.3.4(react@18.0.0): {}
`,
        'v6, git': v6('github.com/o/gitlib/abc'),
        'v6, registry': v6('npm.example.com/gitlib@1.0.0'),
        'v5, registry': `lockfileVersion: 5.4
dependencies:
  gitlib: npm.example.com/gitlib/1.0.0
devDependencies:
  debug: 4.3.4_react@18.0.0
packages:
  npm.example.com/gitlib/1.0.0:
    ${sri}
    name: gitlib
    version: 1.0.0
    dependencies: {debug: 4.3.4_react@18.0.0}
    dev: false
  /debug/4.3.4_react@18.0.0:
    ${sri}
`,
    };
    for (const [name, text] of Object.entries(files)) {
        write('pnpm-lock.yaml', text);
        const { cyclonedx } = await scan();
        const debug = cyclonedx.components.find((c) => c.name === 'debug');
        assert.equal(debug.scope, undefined, name);
        assert.ok(cyclonedx.dependencies.some((d) => d.ref.includes('gitlib') && d.dependsOn.includes(debug['bom-ref'])), `${name}: link`);
    }
});

test('pnpm: an odd entry does not cost the whole lock file', async () => {
    for (const odd of ['{specifier: 1, toString: 1}', '{version: {toString: 1}}', '[1]', 'null']) {
        for (const type of ['dependencies', 'devDependencies', 'optionalDependencies']) {
            write('pnpm-lock.yaml', `lockfileVersion: '9.0'\nimporters:\n  a: null\n  b:\n    ${type}:\n      x: ${odd}\npackages:\n  lodash@4.17.20: {resolution: {integrity: sha512-AA==}}\nsnapshots:\n  lodash@4.17.20:\n    optionalDependencies: {x: ${odd}}\n`);
            assert.deepEqual(await scopes(), { 'lodash@4.17.20': 'required' }, `v9 ${type} ${odd}`);
            write('pnpm-lock.yaml', `lockfileVersion: '6.0'\n${type}:\n  x: ${odd}\npackages:\n  /lodash@4.17.20:\n    resolution: {integrity: sha512-AA==}\n    optionalDependencies: {x: ${odd}}\n`);
            assert.deepEqual(await scopes(), { 'lodash@4.17.20': 'required' }, `v6 ${type} ${odd}`);
        }
    }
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
