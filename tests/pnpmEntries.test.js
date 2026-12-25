'use strict';

// pnpm 9 and later install what `snapshots` has, with the fields of the `packages` entry
// added. A `version` field or a source other than the registry beats the version in the key.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { parseLockFile } = require('../src/parsers/index');

function parse(text) {
    const dir  = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-pnpm-'));
    const file = path.join(dir, 'pnpm-lock.yaml');
    const { warn } = console;
    console.warn = () => {};
    try {
        fs.writeFileSync(file, text);
        return parseLockFile({ type: 'pnpm-lock', path: file });
    } finally {
        console.warn = warn;
        fs.rmSync(dir, { recursive: true });
    }
}
const list = (text) => [...new Set(parse(text).map((c) => `${c.name}@${c.version}`))].sort();

const V9  = "lockfileVersion: '9.0'\n";
const SRI = 'resolution: {integrity: sha512-AA==}';
const v9  = (packages, snapshots) => `${V9}packages:${packages}\nsnapshots:${snapshots}\n`;

test('a `version` field is listed next to the version in the key', () => {
    const both = ['a@1.0.0', 'a@2.0.0'];
    assert.deepEqual(list(v9(`\n  a@2.0.0: {${SRI}, version: 1.0.0}`, '\n  a@2.0.0: {}')), both);
    assert.deepEqual(list(v9(`\n  a@2.0.0: {${SRI}}`, '\n  a@2.0.0: {version: 1.0.0}')), both);
    assert.deepEqual(list(v9(`\n  a@2.0.0: {${SRI}, name: a, version: 1.0.0}`, '\n  a@2.0.0(b@1.0.0): {}')), both);
    assert.deepEqual(list(`lockfileVersion: '6.0'\npackages:\n  /a@2.0.0: {${SRI}, version: 1.0.0}\n`), both);
    assert.deepEqual(list(v9(`\n  a@2.0.0: {${SRI}, version: 2.0.0}`, '\n  a@2.0.0: {}')), ['a@2.0.0']);
});

test('each set of peers can have its own version', () => {
    const text = v9(`\n  a@3.0.0: {${SRI}}`, '\n  a@3.0.0(b@1.0.0): {version: 1.0.0}\n  a@3.0.0(b@2.0.0): {version: 2.0.0}');
    assert.deepEqual(list(text), ['a@1.0.0', 'a@2.0.0', 'a@3.0.0']);
});

test('a `version` field that is no version counts as not checked, and is not copied', () => {
    for (const odd of ['"https://user:hunter2@example.com/a.tgz"', '2.0.0/../a-1.0.0', '^1.0.0', '1.10', '[1.0.0]', '{a: 1}']) {
        assert.deepEqual(list(v9(`\n  a@2.0.0: {${SRI}, version: ${odd}}`, '\n  a@2.0.0: {}')), ['a@2.0.0', 'a@unknown'], odd);
    }
});

test('a snapshot without a `packages` entry is listed, with its hashes and links', () => {
    const text = v9(' {}', `\n  a@1.0.0(b@2.0.0): {${SRI}, dependencies: {b: 2.0.0}}\n  b@2.0.0: {${SRI}}`);
    const found = parse(text);
    assert.deepEqual(found.map((c) => `${c.name}@${c.version}`), ['a@1.0.0', 'b@2.0.0']);
    assert.equal(found[0].hashes.length, 1);
    assert.deepEqual(found[0].dependsOn, ['pkg:npm/b@2.0.0']);
    assert.deepEqual(list(`${V9}snapshots:\n  a@1.0.0:\n`), ['a@1.0.0']);
});

test('a source in the snapshot counts too', () => {
    const tarball = 'https://registry.npmjs.org/a/-/a-1.0.0.tgz';
    assert.deepEqual(list(v9('\n  a@2.0.0: {}', `\n  a@2.0.0: {resolution: {tarball: ${tarball}}}`)), ['a@1.0.0', 'a@2.0.0']);
});

test('a registry key with a git or folder source is not a known version', () => {
    for (const source of ['{type: git, repo: https://github.com/o/r, commit: abc}', '{type: directory, directory: ../a}']) {
        assert.deepEqual(list(v9(`\n  a@2.0.0: {resolution: ${source}}`, '\n  a@2.0.0: {}')), ['a@2.0.0', 'a@unknown']);
        assert.deepEqual(list(`lockfileVersion: '6.0'\npackages:\n  /a@2.0.0: {resolution: ${source}}\n`), ['a@2.0.0', 'a@unknown']);
    }
});

test('git dependencies are listed as before', () => {
    const git = '{type: git, repo: https://github.com/o/a, commit: abc}';
    assert.deepEqual(list(v9(`\n  a@git+https://github.com/o/a#abc: {resolution: ${git}, version: 1.0.0}`, '\n  a@git+https://github.com/o/a#abc: {}')), ['a@unknown']);
    assert.deepEqual(list(`lockfileVersion: '6.0'\npackages:\n  github.com/o/a/abc: {resolution: ${git}, name: a, version: 1.0.0}\n`), ['a@1.0.0']);
});

test('a file that is not plain YAML, as pnpm writes it, counts as not checked', () => {
    const NOT_READ = 'unknown@unknown';
    const entry = (more, before = '') => `${before}${v9(`\n  a@2.0.0:\n    ${SRI}${more}`, '\n  a@2.0.0: {}')}`;
    assert.deepEqual(list(entry('\n    cpu: [x64]\n    "deprecated": "a: *b, <<"')), ['a@2.0.0']);
    for (const text of [
        entry('\n    <<: {version: 1.0.0}'), entry('\n    <<: null'), entry('\n    <<: *x', 'x: &x {version: 1.0.0, y: &x {z: 1}}\n'),
        entry('\n    ? [version]\n    : 1.0.0'), entry('\n    ? !!str version\n    : 1.0.0'), entry('\n    ? null\n    : 1.0.0'),
        entry('\n    # note\r    version: 1.0.0'), entry('\n    __proto__: {version: 1.0.0}'),
        entry('\n    os: &os [linux]'), entry('\n    <<: {version: 1.0.0}', '%YAML 1.1\n---\n'),
    ]) {
        assert.ok(list(text).includes('a@2.0.0') && list(text).includes(NOT_READ), text);
    }
    assert.deepEqual(list(`${V9}packages: {} # x\rsnapshots:\r  a@1.0.0: {${SRI}}\n`), [NOT_READ]);
    assert.deepEqual(list(`${V9}? [snapshots]\n: a@1.0.0: {${SRI}}\n`), [NOT_READ]);
    assert.deepEqual(list(entry('').replace(/\n/g, '\r\n')), ['a@2.0.0']);
});

test('a file with merge conflict markers counts as not checked, also when it is valid YAML', () => {
    const half = (name) => `{lockfileVersion: '9.0', packages: {${name}: {${SRI}}}, snapshots: {${name}: {}}`;
    const text = `<<<<<<< a\n--- ${half('a@1.0.0')}, x: "\n=======\n${half('b@1.0.0')},\n>>>>>>> b\n#" , k: 1\n}\n`;
    assert.deepEqual(list(text), ['a@1.0.0', 'unknown@unknown']);
});

test('each YAML document is read by its own format', () => {
    const second = v9(' {}', `\n  a@1.0.0: {${SRI}}`);
    assert.deepEqual(list(`---\nlockfileVersion: '6.0'\npackages:\n  /b@1.0.0: {${SRI}}\n---\n${second}`), ['a@1.0.0', 'b@1.0.0']);
    assert.deepEqual(list(`---\n${v9(`\n  a@2.0.0: {${SRI}, version: 1.0.0}`, '')}---\n${v9(`\n  a@2.0.0: {${SRI}}`, '')}`), ['a@1.0.0', 'a@2.0.0']);
});

test('snapshots are read whatever the file says its format is', () => {
    const text = `lockfileVersion: '6.0'\npackages:\n  /b@1.0.0: {${SRI}}\nsnapshots:\n  a@1.0.0: {${SRI}}\n`;
    assert.deepEqual(list(text), ['a@1.0.0', 'b@1.0.0']);
});

test('names every object has, and empty entries', () => {
    const text = v9('\n  constructor@1.0.0: null\n  toString@1.0.0: {version: 2.0.0}', '\n  constructor@1.0.0: null\n  valueOf: {version: 1.0.0}\n  __proto__: {version: 1.0.0}');
    const found = list(text);
    for (const id of ['constructor@1.0.0', 'toString@1.0.0', 'toString@2.0.0']) assert.ok(found.includes(id), id);
});
