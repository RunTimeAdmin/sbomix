'use strict';

// A package in package-lock.json is linked to the versions it gets when it is installed:
// those in the nearest node_modules folder, going up from its own.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { parsePackageLock } = require('../src/parsers/npm');

/** { "name@version": ["name@version", ...] } */
function links(lock) {
    const dir  = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-links-'));
    const file = path.join(dir, 'package-lock.json');
    const name = (purl) => decodeURIComponent(purl.replace('pkg:npm/', ''));
    try {
        fs.writeFileSync(file, JSON.stringify(lock));
        return Object.fromEntries(parsePackageLock(file).map((c) => [name(c.purl), c.dependsOn.map(name)]));
    } finally {
        fs.rmSync(dir, { recursive: true });
    }
}
const v3  = (packages) => links({ lockfileVersion: 3, packages: { '': {}, ...packages } });
const pkg = (version, ...deps) => ({ version, dependencies: Object.fromEntries(deps.map((d) => [d, '*'])) });

test('a nested package gets the nested version', () => {
    assert.deepEqual(v3({
        'node_modules/a': pkg('1.0.0', 'b', '@s/d'),
        'node_modules/a/node_modules/b': pkg('2.0.0', 'c', '@s/d'),
        'node_modules/a/node_modules/b/node_modules/c': pkg('3.0.0', 'b', 'e'),
        'node_modules/a/node_modules/@s/d': pkg('2.0.0', 'c', 'b'),
        'node_modules/a/node_modules/c': pkg('2.0.0'),
        'node_modules/b': pkg('1.0.0', 'c', '@s/d'),
        'node_modules/c': pkg('1.0.0'),
        'node_modules/@s/d': pkg('1.0.0', 'b'),
        'node_modules/e': pkg('1.0.0'),
    }), {
        'a@1.0.0': ['b@2.0.0', '@s/d@2.0.0'],
        'b@2.0.0': ['c@3.0.0', '@s/d@2.0.0'],
        'c@3.0.0': ['b@2.0.0', 'e@1.0.0'],
        '@s/d@2.0.0': ['c@2.0.0', 'b@2.0.0'],
        'c@2.0.0': [],
        'b@1.0.0': ['c@1.0.0', '@s/d@1.0.0'],
        'c@1.0.0': [],
        '@s/d@1.0.0': ['b@1.0.0'],
        'e@1.0.0': [],
    });
});

test('workspaces have their own node_modules folder', () => {
    assert.deepEqual(v3({
        'packages/app': pkg('0.1.0', 'b', 'c', 'missing'),
        'packages/app/node_modules/b': pkg('2.0.0', 'c'),
        'packages/app/node_modules/d': pkg('2.0.0', 'b'),
        'packages/app/plugins/p': pkg('0.2.0', 'b'),
        'node_modules/b': pkg('1.0.0'),
        'node_modules/c': pkg('1.0.0', 'b'),
        'node_modules/app': { link: true, resolved: 'packages/app' },
    }), {
        'packages/app@0.1.0': ['b@2.0.0', 'c@1.0.0'],
        'b@2.0.0': ['c@1.0.0'],
        'd@2.0.0': ['b@2.0.0'],
        'packages/app/plugins/p@0.2.0': ['b@2.0.0'],
        'b@1.0.0': [],
        'c@1.0.0': ['b@1.0.0'],
    });
});

test('an alias is linked by its real name', () => {
    assert.deepEqual(v3({
        'node_modules/a': pkg('1.0.0', 'colors'),
        'node_modules/colors': { name: 'chalk', version: '5.6.1' },
    }), { 'a@1.0.0': ['chalk@5.6.1'], 'chalk@5.6.1': [] });
});

test('lock files of npm 6 and older are linked to installed versions, not ranges', () => {
    assert.deepEqual(links({
        lockfileVersion: 1,
        requires: true,
        dependencies: {
            a: { version: '1.0.0', requires: { b: '^2.0.0', c: '1.x', gone: '*' }, dependencies: { b: { version: '2.0.0', requires: { c: '>=1', b: '*' } } } },
            b: { version: '1.0.0', requires: { colors: 'npm:chalk@^5.0.0' } },
            c: { version: '1.0.0' },
            colors: { version: 'npm:chalk@5.6.1' },
        },
    }), {
        'b@2.0.0': ['c@1.0.0', 'b@2.0.0'],
        'a@1.0.0': ['b@2.0.0', 'c@1.0.0'],
        'b@1.0.0': ['chalk@5.6.1'],
        'c@1.0.0': [],
        'chalk@5.6.1': [],
    });
});

test('odd paths and deep folders are read, and take no time', () => {
    const deps = Array.from({ length: 2000 }, (_, i) => `d${i}`);
    const requires = Object.fromEntries(deps.map((name) => [name, '*']));
    const start = Date.now();
    assert.deepEqual(v3({ '/x': pkg('1.0.0', 'd1'), 'node_modules/d1': pkg('1.0.0') })['/x@1.0.0'], ['d1@1.0.0']);
    for (const part of ['x/', '/', 'node_modules/x/']) {
        v3({ [`${part.repeat(100_000)}node_modules/a`]: pkg('1.0.0', ...deps), 'node_modules/d1': pkg('1.0.0') });
    }
    let dependencies = Object.fromEntries(deps.slice(0, 200).map((name) => [name, { version: '1.0.0', requires }]));
    for (let i = 0; i < 300; i++) dependencies = { [`p${i}`]: { version: '1.0.0', dependencies } };
    links({ lockfileVersion: 1, dependencies });
    assert.ok(Date.now() - start < 10_000);
});
