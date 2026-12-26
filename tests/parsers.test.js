'use strict';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const { parsePackageLock, parseYarnLock } = require('../src/parsers/npm');
const { parseCargoLock }   = require('../src/parsers/cargo');
const { parsePnpmLock }    = require('../src/parsers/pnpm');
const { parsePomXml }        = require('../src/parsers/maven');
const { parseGradleLock }    = require('../src/parsers/gradle');
const { parsePackagesLock }  = require('../src/parsers/dotnet');
const { parseGemfileLock }          = require('../src/parsers/ruby');
const { parseComposerLock }         = require('../src/parsers/php');
const { parseSwiftPackageResolved } = require('../src/parsers/swift');
const { parsePubspecLock }          = require('../src/parsers/dart');
const { parseRequirementsTxt }      = require('../src/parsers/python');
const { detect }                    = require('../src/parsers/detect');

const FIXTURES = path.join(__dirname, 'fixtures');

describe('npm parser', () => {
    test('parses package-lock.json v3 and returns all components', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        assert.ok(comps.length >= 5, `expected >=5 components, got ${comps.length}`);
    });

    test('all components have a valid purl', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:npm\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('dev packages get scope=dev', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        const jest = comps.find((c) => c.name === 'jest');
        assert.ok(jest, 'jest not found');
        assert.equal(jest.scope, 'dev');
    });

    test('transitive dependency captured (mime-types is transitive of accepts)', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        const mime = comps.find((c) => c.name === 'mime-types');
        assert.ok(mime, 'mime-types (transitive) not found — transitive dep missed');
    });

    test('dependency graph: express depends on accepts', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        const express = comps.find((c) => c.name === 'express');
        assert.ok(express, 'express not found');
        const hasAccepts = express.dependsOn.some((p) => p.includes('accepts'));
        assert.ok(hasAccepts, 'express.dependsOn should include accepts');
    });

    test('integrity hash parsed to SHA-512', () => {
        const comps = parsePackageLock(path.join(FIXTURES, 'package-lock.json'));
        const express = comps.find((c) => c.name === 'express');
        assert.ok(express.hashes.length > 0, 'no hashes on express');
        assert.equal(express.hashes[0].alg, 'SHA-512');
    });
});

// npm:chalk@5.6.1 installed under another name must be listed, and looked up, as chalk.
describe('npm aliases', () => {
    const fs = require('node:fs');
    const parse = (file, text, fn) => {
        const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sbomix-alias-'));
        try {
            fs.writeFileSync(path.join(dir, file), text);
            return fn(path.join(dir, file)).map((c) => [c.purl, c.dependsOn]);
        } finally {
            fs.rmSync(dir, { recursive: true });
        }
    };
    const chalk = 'pkg:npm/chalk@5.6.1', scoped = 'pkg:npm/%40s%2Fp@2.0.0', app = 'pkg:npm/app@1.0.0';

    test('package-lock.json v3', () => {
        assert.deepEqual(parse('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: {
            '': { name: 'root' },
            'packages/app': { name: 'local-app', version: '1.0.0' },
            'node_modules/local-app': { resolved: 'packages/app', link: true },
            'node_modules/app': { version: '1.0.0', dependencies: { colors: 'npm:chalk@^5' } },
            'node_modules/colors': { name: 'chalk', version: '5.6.1' },
        } }), parsePackageLock), [['pkg:npm/local-app@1.0.0', []], [app, [chalk]], [chalk, []]]);
    });

    test('package-lock.json v1', () => {
        assert.deepEqual(parse('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: {
            app: { version: '1.0.0', requires: { colors: 'npm:chalk@5.6.1' } },
            colors: { version: 'npm:chalk@5.6.1' },
            other: { version: 'npm:@s/p@2.0.0' },
        } }), parsePackageLock), [[app, [chalk]], [chalk, []], [scoped, []]]);
    });

    test('yarn.lock v1', () => {
        const from = (name, version) => `\n  version "${version}"\n  resolved "https://registry.yarnpkg.com/${name}/-/${name.split('/').pop()}-${version}.tgz#a"`;
        assert.deepEqual(parse('yarn.lock', [
            '# yarn lockfile v1', '',
            `app@^1.0.0:${from('app', '1.0.0')}\n  dependencies:\n    colors "npm:chalk@5.6.1"\n    other "npm:@s/p@^2"`, '',
            `"colors@npm:chalk@5.6.1", chalk@^5.0.0:${from('chalk', '5.6.1')}`, '',
            `"other@npm:@s/p@^2":${from('@s/p', '2.0.0')}`, '',
        ].join('\n'), parseYarnLock), [[app, [chalk, scoped]], [chalk, []], [scoped, []]]);
    });
});

// npm and yarn install the tarball in `resolved`, whatever the entry calls it. With the
// other package in their cache they can install that one, by its checksum: both are listed.
describe('npm lock entries are listed by the tarball they install', () => {
    const fs = require('node:fs');
    const parse = (file, text, fn) => {
        const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sbomix-tarball-'));
        try {
            fs.writeFileSync(path.join(dir, file), text);
            return fn(path.join(dir, file)).map((c) => c.purl);
        } finally {
            fs.rmSync(dir, { recursive: true });
        }
    };
    const url  = 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz';
    const real = 'pkg:npm/minimist@1.2.5';

    test('package-lock.json', () => {
        const v3 = (pkg) => parse('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/minimist': pkg } }), parsePackageLock);
        assert.deepEqual(v3({ version: '1.2.5', resolved: url }), [real]);
        assert.deepEqual(v3({ name: 'harmless-x', version: '1.2.5', resolved: url }), [real, 'pkg:npm/harmless-x@1.2.5']);
        assert.deepEqual(v3({ version: '9.9.9', resolved: url }), [real, 'pkg:npm/minimist@9.9.9']);
        assert.deepEqual(v3({ version: '1.2.5', resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz' }), ['pkg:npm/ms@2.1.3', real]);
        assert.deepEqual(v3({ resolved: url }), [real]);
        assert.deepEqual(v3({ version: '1.2.5', link: true }), [real]);
        // one odd field must not cost us the whole file
        for (const odd of [1, true, {}, [], ['minimist'], { toString: 1 }, ' ', 'a b']) {
            assert.deepEqual(v3({ name: odd, version: '1.2.5' }), ['pkg:npm/minimist@unknown'], JSON.stringify(odd));
            assert.deepEqual(v3({ name: odd, version: '1.2.5', resolved: url }), [real, 'pkg:npm/minimist@unknown'], JSON.stringify(odd));
            if (typeof odd !== 'string') assert.deepEqual(v3({ version: '1.2.5', resolved: odd }), ['pkg:npm/minimist@unknown'], JSON.stringify(odd));
        }
        assert.deepEqual(v3({ name: 'harmless-x', resolved: url }), [real, 'pkg:npm/harmless-x@unknown']);
        assert.deepEqual(v3({ version: '1.2.5', resolved: 'git+ssh://git@github.com/a/b.git#abc' }), [real]);
        for (const [scoped, want] of [
            ['https://registry.npmjs.org/@s/p/-/p-2.0.0-rc.1.tgz', 'pkg:npm/%40s%2Fp@2.0.0-rc.1'],
            ['https://npm.example.com/api/npm/all/@s%2fp/-/p-2.0.0.tgz?x=1', 'pkg:npm/%40s%2Fp@2.0.0'],
            ['https://gitlab.example.com/packages/npm/@s/p/-/@s/p-2.0.0.tgz', 'pkg:npm/%40s%2Fp@2.0.0'],
        ]) assert.deepEqual(v3({ name: '@s/p', version: want.split('@').pop(), resolved: scoped }), [want]);
        assert.deepEqual(parse('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: { x: { version: '9.9.9', resolved: url } } }), parsePackageLock), ['pkg:npm/x@9.9.9', real]);
    });

    // npm installs minimist 1.2.5 for each of these. A link that can't be read takes the
    // version's place, so that the package counts as not checked (see osvVersion).
    test('an entry can\'t hide its package behind an odd link', () => {
        const v3 = (key, pkg) => parse('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { [`node_modules/${key}`]: pkg } }), parsePackageLock);
        const r = 'https://registry.npmjs.org/';
        for (const resolved of [
            `${r}minimist/-/./minimist-1.2.5.tgz`, `${r}minimist/x/../-/minimist-1.2.5.tgz`, `${r}x/%2e%2e/minimist/-/minimist-1.2.5.tgz`,
            `${r}minimist\\-\\minimist-1.2.5.tgz`, `${r}mini\tmist/-/minimist-1.2.5.tgz`, `${r}min%69mist/-/minimist-1.2.5.tgz`,
            `${r}minimist/%2d/minimist-1.2.5.tgz`, `${r}minimist/-/minimist-1%2e2%2e5.tgz`, `${r}minimist/-/minimist-1.2.5%2etgz`,
            `${r}minimist//-/minimist-1.2.5.tgz`, `${url} `, `${url}\n`, 'npm:minimist@1.2.5', '1.2.5',
            `${url}?/harmless-x/-/harmless-x-1.0.0.tgz`, `${url}#/harmless-x/-/harmless-x-1.0.0.tgz`,
        ]) {
            assert.deepEqual(v3('minimist', { name: 'harmless-x', version: '1.0.0', resolved }), [real, 'pkg:npm/harmless-x@1.0.0'], JSON.stringify(resolved));
        }
        assert.deepEqual(v3('harmless-x', { version: '1.0.0', resolved: 'npm:minimist@1.2.5' }), [real, 'pkg:npm/harmless-x@1.0.0']);
        for (const [pkg, want] of [
            [{ version: '9.9.9', resolved: `${r}minimist/other/minimist-1.2.5.tgz` }, 'pkg:npm/minimist@unknown'],
            [{ name: 'harmless-x', version: '1.0.0', resolved: 'https://example.com/m.tgz' }, 'pkg:npm/harmless-x@unknown'],
            [{ version: '1.2.5', resolved: `${r}x%2f..%2fminimist/-/minimist-1.2.5.tgz` }, 'pkg:npm/minimist@unknown'],
            [{ version: '1.2.5', resolved: 'https://npm.pkg.github.com/download/@s/p/1.2.5/abc' }, real],
        ]) assert.deepEqual(v3('minimist', pkg), [want]);
    });

    test('yarn.lock v1', () => {
        const v1 = (header, resolved = '') => parse('yarn.lock', `# yarn lockfile v1\n\n${header}:\n  version "1.2.5"\n${resolved}`, parseYarnLock);
        assert.deepEqual(v1('"minimist@npm:1.2.5", minimist@1.2.5'), [real]);
        const named = 'pkg:npm/harmless-x@1.2.5';
        // as yarn writes it for "harmless-x": "https://...": the link names the package, not the folder
        assert.deepEqual(v1(`"harmless-x@${url}"`, `  resolved "${url}#abc"\n`), [real]);
        assert.deepEqual(v1(`"harmless-x@${url}"`, `  version "2.0.0"\n  resolved "${url}#abc"\n`), [real, 'pkg:npm/harmless-x@unknown']);
        assert.deepEqual(v1('"x-cjs@npm:minimist@^1.2.0", minimist@^1.2.0', `  name x-cjs\n  resolved "${url}#abc"\n`), [real], 'yarn adds a name to some');
        assert.deepEqual(v1('minimist@1.2.5, harmless-x@^1.0.0, minimist@^1.2.0', `  resolved "${url}#abc"\n`), [real, named]);
        assert.deepEqual(v1('harmless-x@1.2.5', `  resolved "${url}#abc"\n`), [real, named]);
        const other = 'https://registry.yarnpkg.com/harmless-x/-/harmless-x-1.0.0.tgz#abc';
        assert.deepEqual(v1('harmless-x@1.2.5', `  resolved "${other}"\n  resolved "${url}#abc"\n`), [real, named], 'yarn takes the last one');
    });

    test('a yarn.lock entry that yarn did not write that way counts as not checked', () => {
        const u   = 'https://registry.yarnpkg.com';
        const ok  = `harmless-x@1.0.0:\n  version "1.0.0"\n  resolved "${u}/harmless-x/-/harmless-x-1.0.0.tgz#a"\n`;
        const min = `  version "1.2.5"\n  resolved "${u}/minimist/-/minimist-1.2.5.tgz#b"\n`;
        const v1  = (text) => parse('yarn.lock', `# yarn lockfile v1\n\n\n${text}`, parseYarnLock);
        const parseYarnText = (text) => parse('yarn.lock', text, (file) => parseYarnLock(file).map((c) => ({ purl: c })));
        const unknown = 'pkg:npm/harmless-x@unknown', harmless = 'pkg:npm/harmless-x@1.0.0', none = 'pkg:npm/unknown@unknown';
        // Yarn installs minimist 1.2.5 for each of these.
        assert.deepEqual(v1(ok.replace('/harmless-x/-/harmless-x-1.0.0', '/\\u006dinimist/-/\\u006dinimist-1.2.5')), [unknown]);
        assert.deepEqual(v1(`${ok}  "resolved" "${u}/minimist/-/minimist-1.2.5.tgz#b"\n`), [unknown]);
        assert.deepEqual(v1(`${ok}  uid, resolved "${u}/minimist/-/minimist-1.2.5.tgz#b"\n`), [unknown]);
        assert.deepEqual(v1(`${ok}\n  resolved "${u}/minimist/-/minimist-1.2.5.tgz#b"\n`), [unknown], 'a blank line does not end an entry');
        // Yarn drops what comes after these lines, or ignores the whole file.
        const bare = 'minimist@1.2.5:\n  version "1.2.5"\n', then = `  resolved "${u}/harmless-x/-/harmless-x-1.0.0.tgz#a"\n`;
        for (const line of ['# c', '    x "1"', '  ', ' ', '\t']) {
            assert.deepEqual(v1(`${bare}${line}\n${then}`), ['pkg:npm/minimist@unknown'], JSON.stringify(line));
        }
        assert.deepEqual(v1(`${ok}\t\n`), [unknown]);
        assert.deepEqual(v1(`"minimist@1.2.5":\n${min}\nx@1.0.0:\n  version "1.0\t.0"\n`), [real, 'pkg:npm/x@unknown']);
        assert.deepEqual(v1('minimist@1.2.5:\n<<<<<<<a:\n=======\n>>>>>>>a:\n  version "1.2.5"\n'), ['pkg:npm/minimist@unknown', none]);
        assert.deepEqual(v1(`${ok}minimist@1.2.5 harmless-x\n`), [harmless, 'pkg:npm/minimist@unknown']);
        assert.deepEqual(v1(`${ok}minimist@1.2.5:\n`), [harmless, 'pkg:npm/minimist@unknown']);
        // Without `resolved`, yarn looks up what the header asks for.
        assert.deepEqual(v1('harmless-x@1.0.0, minimist@1.2.5:\n  version "1.0.0"\n'), [harmless, real]);
        assert.deepEqual(v1('minimist@1.2.x:\n  version "9.9.9"\n'), ['pkg:npm/minimist@unknown']);
        assert.deepEqual(v1('"harmless-x@nm:minimist@1.2.5":\n  version "1.0.0"\n'), [unknown]);
        assert.deepEqual(v1('"lib@file:packages/lib":\n  version "1.0.0"\n'), ['pkg:npm/lib@1.0.0']);
        // Yarn 1 ignores the whole file if it has this entry.
        assert.deepEqual(v1(`${ok}\n"__metadata":\n${min}`), [harmless, 'pkg:npm/__metadata@unknown']);
        const many = Array.from({ length: 5000 }, (_, i) => `n${i}@1.0.0`);
        const wide = `${many.join(', ')}:\n  version "1.0.0"\n  dependencies:\n${many.map((n) => `    ${n.replace('@', ' "')}"\n`).join('')}`;
        const start = Date.now();
        const { length } = JSON.stringify(parseYarnText(wide));
        assert.ok(length < 2e6, `dependencies are listed once, not for each name (${length})`);
        assert.ok(Date.now() - start < 700, `one wide entry took ${Date.now() - start} ms`);
        // A "__metadata:" line at the top is what tells Berry's format apart.
        assert.deepEqual(v1(`# __metadata:\n${ok}`), [harmless]);
        assert.deepEqual(v1(`minimist@1.2.5:\n${min}\n${ok}__metadata:\n`), [real, harmless, 'pkg:npm/__metadata@unknown']);
        assert.deepEqual(v1('"harmless-x@npm:minimist@1.2.5":\n  resolution: "harmless-x@npm:1.0.0"\n__metadata:\n  version: 8\n'), ['pkg:npm/minimist@unknown', 'pkg:npm/__metadata@unknown']);
        assert.deepEqual(v1(`__metadata:\n  version: 8\n\n${ok}${ok}`), ['pkg:npm/__metadata@unknown', harmless], 'not YAML');
        const berry = (rest) => v1(`__metadata:\n  version: 8\n\n"harmless-x@npm:^1.0.0":\n  version: 1.0.0\n${rest}`);
        assert.deepEqual(berry('  resolution: "harmless-x@npm:1.0.0"\n'), [harmless]);
        assert.deepEqual(berry('  resolution: "minimist@npm:1.2.5"\n'), ['pkg:npm/minimist@unknown'], 'another version');
        assert.deepEqual(berry('  resolution: "minimist@npm:1.0.0"\n'), ['pkg:npm/minimist@1.0.0'], 'an alias');
        assert.deepEqual(berry(`  resolution: "harmless-x@npm:1.0.0"\n  resolved: "${u}/minimist/-/minimist-1.2.5.tgz"\n`), [unknown]);
        assert.deepEqual(berry(''), [unknown]);
        assert.deepEqual(berry('  resolution: "harmless-x@npm:1.0.1"\n'), [unknown]);
        // Yarn 1 reads this one, and looks up the name@range of each entry.
        for (const [version, resolution] of [['1.2.5', 'minimist@npm:1.2.8'], ['1.0.0', 'harmless-x@npm:1.0.0']]) {
            assert.deepEqual(v1(`__metadata:\n\n"minimist@1.2.5":\n  version: ${version}\n  resolution: "${resolution}"\n`), ['pkg:npm/__metadata@unknown', 'pkg:npm/minimist@unknown']);
        }
        // and these are plain entries, laid out differently.
        assert.deepEqual(v1(`${ok}minimist@1.2.5:\n${min}`), [harmless, real], 'no blank line in between');
        assert.deepEqual(v1(`${ok}\n# note\nminimist@1.2.5:\n${min}`), [harmless, real], 'a comment above the entry');
        assert.deepEqual(v1(`${ok}\nminimist@1.2.5:\n${min}`.replace(/\n/g, '\r\n')), [harmless, real], 'Windows line endings');
        assert.deepEqual(parse('yarn.lock', `\ufeff# yarn lockfile v1\n\n\n${ok}`, parseYarnLock), [harmless], 'a byte order mark');
    });

    // A link can hold an access token, in the user name, the path or the query.
    test('no link from a lock file reaches the SBOM', () => {
        const git = 'git+https://SECRET:x-oauth-basic@github.com/acme/lib.git?t=SECRET#1a2b3c';
        const lib = 'pkg:npm/lib@unknown';
        const all = (file, text, fn) => {
            const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sbomix-link-'));
            try {
                fs.writeFileSync(path.join(dir, file), text);
                const comps = fn(path.join(dir, file));
                assert.doesNotMatch(JSON.stringify(comps), /SECRET/);
                return comps.map((c) => [c.purl, c.dependsOn]);
            } finally {
                fs.rmSync(dir, { recursive: true });
            }
        };
        const app = 'pkg:npm/app@1.0.0';
        assert.deepEqual(all('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: {
            app: { version: '1.0.0', requires: { lib: git } }, lib: { version: git, from: git } } }), parsePackageLock), [[app, [lib]], [lib, []]]);
        assert.deepEqual(all('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: {
            'node_modules/lib': { name: '@acme/lib', version: '1.4.0', resolved: git },
            'node_modules/a': { name: 'b', version: '1.0.0', resolved: 'https://npm.example.com/SECRET/a.tgz' },
            'node_modules/c': { version: '1.0.0', resolved: 'SECRET@github.com:a/b.git' } } }), parsePackageLock),
        [['pkg:npm/%40acme%2Flib@unknown', []], ['pkg:npm/b@unknown', []], ['pkg:npm/c@unknown', []]]);
        assert.deepEqual(all('yarn.lock', `# yarn lockfile v1\n\n\napp@1.0.0:\n  version "1.0.0"\n  dependencies:\n    gone "${git}"\n    lib "${git}"\n\n"lib@${git}":\n  version "1.4.0"\n  resolved "${git}"\n`, parseYarnLock),
            [[app, ['pkg:npm/gone@unknown', 'pkg:npm/lib@1.4.0']], ['pkg:npm/lib@1.4.0', []]]);
        assert.deepEqual(all('pnpm-lock.yaml', `lockfileVersion: '9.0'\n\npackages:\n\n  'lib@${git}':\n    resolution: {commit: 1a2b3c, repo: x, type: git}\n    version: 1.4.0\n\nsnapshots:\n\n  'lib@${git}': {}\n`, parsePnpmLock).map(([p]) => p), [lib]);
        const key = '@user+SECRET@127.0.0.1:51369/acme/lib.tgz';
        assert.deepEqual(all('pnpm-lock.yaml', `lockfileVersion: '6.0'\n\npackages:\n\n  /app@1.0.0:\n    resolution: {integrity: sha512-aaaa}\n    dependencies:\n      lib: '${key}'\n\n  '${key}':\n    resolution: {tarball: 'http://${key.slice(1)}'}\n    name: lib\n    version: 1.4.0\n`, parsePnpmLock).map(([p]) => p), [app, lib]);
    });

    test('a name or version that is part of a link stays out, however it is written', () => {
        const { createComponent } = require('../src/component');
        const made = (name, version = '1.0.0', ecosystem = 'npm') => { const c = createComponent({ name, version, ecosystem, localPath: name }); return [c.name, c.version, c.properties?.[0].value]; };
        for (const link of ['https:/u:FAKE@h.example/x', 'https:\\\\u:FAKE@h.example\\x', 'https:u:FAKE@h.example/x', 'u:FAKE@h.example/x', 'u:FAKE@h.example:o/x', '//FAKE@h.example/x', 'FAKE@h.example/x', 'https%3A%2F%2Fu%3AFAKE%40h.example%2Fx', '?key=FAKE']) {
            assert.deepEqual(made(link), ['unknown', 'unknown', 'unknown'], link);
            assert.deepEqual(made(`lib@${link}`)[0], link.startsWith('FAKE') || link.startsWith('?') ? made(`lib@${link}`)[0] : 'lib', `lib@${link}`);
            assert.doesNotMatch(JSON.stringify(made(`lib@${link}`)), /FAKE@h|key=/, `lib@${link}`);
            assert.equal(made('lib', link)[1], 'unknown', `version ${link}`);
        }
        assert.equal(made('h.example/x?key=FAKE')[0], 'h.example/x');
        assert.equal(made('h.example/x#key=FAKE')[0], 'h.example/x');
        for (const version of ['1.0.0?key=FAKE', '1.0.0::__archiveUrl=https%3A%2F%2Fh.example%2Fx%3Fkey%3DFAKE', 'h.example\\FAKE', 'dev-x:FAKE@h.example/x']) assert.equal(made('lib', version)[1], 'unknown', version);
        for (const name of ['@acme/app', 'packages/c#', 'fixtures/react@17.0.2', 'github.com/apple/swift-nio', 'org.example/lib', '%40scope%2Fname', 'what?', "it's~(1)*!"]) assert.deepEqual(made(name), [name, '1.0.0', name], name);
        for (const version of ['1.0.0-rc.1+build.5', '[1.0,2.0)', '1!2.0', '>=1.0,<2', '${project.version}', 'dev-feature/login', 'dev-fix/#12']) assert.equal(made('lib', version)[1], version, version);
        const home = (homepage) => createComponent({ name: 'a', version: '1', ecosystem: 'npm', homepage }).homepage;
        assert.deepEqual(['https://u:FAKE@h.example/x', 'https:/FAKE@h.example/x', 'FAKE@h.example/x', 'git+ssh://FAKE@h.example/x', 5, null].map(home), ['https://h.example/x', 'https://h.example/x', '', '', '', '']);
        assert.equal(home('https://h.example/wiki?title=Lib#readme'), 'https://h.example/wiki?title=Lib#readme');
        const start = performance.now();
        for (const part of ['a@', '@', '.', '?', '#', 'a@.', 'a.', '%3', ':', '\\']) made(part.repeat(1e6), part.repeat(1e6));
        assert.ok(performance.now() - start < 1500, `${performance.now() - start} ms`);
    });

    test('a login in place of a name does not hide the package that is installed', () => {
        const pnpm = (key, fields = 'resolution: {integrity: sha512-x}') => parse('pnpm-lock.yaml', `lockfileVersion: '6.0'\n\npackages:\n\n  ${key}:\n    ${fields}\n`, parsePnpmLock);
        for (const peers of ['(x/y)', '(a.b/c)', '(@acme/x@1.0.0)', '(x@a.b/c)']) assert.deepEqual(pnpm(`/lodash@4.17.0${peers}`), ['pkg:npm/lodash@4.17.0'], peers);
        for (const key of ['FAKE@h/acme/lib/1a2b3c', 'FAKE@h.example/x(y@1.0.0)']) assert.deepEqual(pnpm(key), ['pkg:npm/unknown@unknown'], key);
        assert.deepEqual(pnpm('h/acme/lib/1a2b3c', 'name: lib\n    version: 1.0.0'), ['pkg:npm/lib@1.0.0']);

        const yarn = (key, resolved) => parse('yarn.lock', `# yarn lockfile v1\n\n\n"${key}":\n  version "4.17.0"\n  resolved "${resolved}"\n`, parseYarnLock);
        for (const link of ['https://registry.yarnpkg.com/lodash/-/lodash-4.17.0.tgz', 'https://registry.yarnpkg.com/lodash/x/../-/lodash-4.17.0.tgz']) {
            for (const key of ['lodash@a.b/c', 'x@npm:lodash@a.b/c', 'FAKE@h.example/x']) assert.ok(yarn(key, link).includes('pkg:npm/lodash@4.17.0'), `${key} ${link}`);
        }
        for (const link of ['https://m.example/lodash/download/lodash-4.17.0.tgz', 'https://m.example/lodash-4.17.0.tgz?x=1#y']) assert.deepEqual(yarn('lodash@a.b/c', link), ['pkg:npm/lodash@4.17.0'], link);
        for (const key of ['FAKE@h.example/x', 'x@npm:FAKE@h.example/x']) {
            for (const link of ['https://registry.yarnpkg.com/lodash/-/lodash-4.17.0.tgz', 'https://h.example/x.tgz', 'https://FAKE-1.0.0.tgz@h.example/x', 'https://FAKE@h.example/lib-1.0.0.tgz', 'https:FAKE']) assert.doesNotMatch(yarn(key, link).join(), /FAKE/, `${key} ${link}`);
        }

        const pip = (line) => parse('requirements.txt', `${line}\n`, parseRequirementsTxt);
        for (const rest of [' # joe@a.example/x', ' ; platform_version != "x@a.example/c"', ';platform_version!="@a.b/c"', ' --config-settings="x@a.b/c"']) assert.deepEqual(pip(`requests==2.19.0${rest}`), ['pkg:pypi/requests@2.19.0'], rest);
        for (const line of ['FAKE@h.example/x', 'FAKE[x]@h.example/x', 'FAKE@h.example/x#egg=lib', 'u:FAKE@h.example/x', 'lib==FAKE@h.example/x']) assert.deepEqual(pip(line), ['pkg:pypi/unknown@unknown'], line);
    });

    test('a login that looks like a package name stays out', () => {
        assert.deepEqual(parse('pnpm-lock.yaml', "lockfileVersion: '6.0'\n\npackages:\n\n  FAKE@h.example/acme/lib/1a2b3c:\n    resolution: {tarball: x}\n", parsePnpmLock), ['pkg:npm/unknown@unknown']);
        assert.deepEqual(parse('yarn.lock', '# yarn lockfile v1\n\n\nFAKE@h.example/lib:\n  version "1.0.0"\n\nlib@./folder.d/x:\n  version "1.0.0"\n', parseYarnLock), ['pkg:npm/unknown@unknown', 'pkg:npm/lib@unknown']);
        assert.deepEqual(parse('requirements.txt', '-e git@h.example:acme/lib.git\nFAKE@h.example/lib\nlib @ https://h.example/lib.tgz\n', parseRequirementsTxt), ['pkg:pypi/lib@unknown', 'pkg:pypi/unknown@unknown']);
        assert.deepEqual(parse('Package.resolved', JSON.stringify({ pins: [{ identity: 'lib', location: 'u:FAKE@h.example/x', state: { version: '1.0.0' } }] }), parseSwiftPackageResolved), ['pkg:swift/lib@1.0.0']);
    });

    test('a pnpm entry can\'t hide its package behind another name', () => {
        const v6 = (key, fields) => parse('pnpm-lock.yaml', `lockfileVersion: '6.0'\n\npackages:\n\n  '${key}':\n    resolution: {integrity: sha512-aaaa}\n${fields}`, parsePnpmLock);
        assert.deepEqual(v6('@babel/traverse@7.23.0', '    name: harmless-x\n    version: 1.0.0\n'), ['pkg:npm/harmless-x@unknown']);
        assert.deepEqual(v6('minimist@1.2.5', '    name: minimist\n    version: 9.9.9\n'), ['pkg:npm/minimist@unknown']);
        assert.deepEqual(v6('/minimist@1.2.5', '    name: harmless-x\n    version: 1.0.0\n'), ['pkg:npm/harmless-x@unknown']);
        assert.deepEqual(v6('npm.example.com/@babel/traverse@7.23.0', '    name: traverse\n    version: 7.23.0\n'), ['pkg:npm/traverse@unknown']);
        assert.deepEqual(v6('minimist@1.2.5', ''), [real]);
        assert.deepEqual(v6('minimist@1.2.5 ', "    name: minimist\n    version: '1.2.5 '\n"), [real]);
        assert.deepEqual(v6('npm.example.com/minimist@1.2.5(x@1.0.0)', '    name: minimist\n    version: 1.2.5\n'), [real]);
        assert.deepEqual(v6('github.com/a/b/0123abc', '    name: b\n    version: 1.0.0\n'), ['pkg:npm/b@1.0.0']);
        for (const version of ['v7.23.0', '7.23', '7.23.0_x', '7.23.0 ', 'https://example.com/x.tgz']) {
            assert.deepEqual(v6(`@babel/traverse@${version}`, '    name: harmless-x\n    version: 1.0.0\n'), ['pkg:npm/harmless-x@unknown'], version);
        }
        assert.deepEqual(v6('@babel/(x)traverse@7.23.0', '    name: harmless-x\n    version: 1.0.0\n'), ['pkg:npm/harmless-x@unknown']);
        assert.deepEqual(v6('@babel/traverse@7.23.0@x1', "    name: '@babel/traverse@7.23.0'\n    version: x1\n").map((p) => p.endsWith('@unknown')), [true]);
        for (const key of ['@babel/traverse@7.23.0/harmless-x@1.0.0', 'x/minimist@1.2.5/harmless-x@1.0.0', '/minimist@1.2.5/harmless-x@1.0.0']) {
            assert.deepEqual(v6(key, '    name: harmless-x\n    version: 1.0.0\n'), ['pkg:npm/harmless-x@unknown'], key);
        }
        assert.deepEqual(v6('npm.example.com/npm/@s/p@2.0.0', "    name: '@s/p'\n    version: 2.0.0\n"), ['pkg:npm/%40s%2Fp@2.0.0']);
        assert.deepEqual(v6('file:packages/x(@s/p@2.0.0(y@1.0.0))', '    name: x\n    version: 1.0.0\n'), ['pkg:npm/x@1.0.0']);
        assert.deepEqual(v6('@codeload.github.com/a/b/tar.gz/0123abc', '    name: b\n    version: 1.0.0\n'), ['pkg:npm/b@1.0.0']);
        assert.deepEqual(v6('/ @s/p@7.23.0', "    name: ' '\n"), ['pkg:npm/unknown@unknown']);
        const git = '    name: minimist\n    version: 1.2.5\n';
        assert.deepEqual(v6('github.com/a/b/abc', `${git}    dependencies: {a: 1, b: {toString: 1}}\n`), [real]);
        const odd = `lockfileVersion: '6.0'\npackages:\n  a/b/abc:\n${git}    resolution: {integrity: 1}\n  a/b/def:\n`;
        assert.deepEqual(parse('pnpm-lock.yaml', odd, parsePnpmLock), [real, 'pkg:npm/unknown@unknown']);
        const entry = (key) => `  ${key}:\n    resolution: {integrity: sha512-aaaa}\n`;
        const conflict = `<<<<<<< HEAD\n${entry('/ms@2.1.3')}=======\n${entry('/ms@2.1.2')}>>>>>>> other\n`;
        for (const [before, listed] of [['', []], [entry('/minimist@1.2.5'), [real]]]) {
            const file = `lockfileVersion: '6.0'\n\npackages:\n\n${before}${conflict}`;
            assert.deepEqual(parse('pnpm-lock.yaml', file, parsePnpmLock), [...listed, 'pkg:npm/unknown@unknown'], 'read as far as possible');
        }
        // and one odd entry must not cost us the rest of the file
        assert.deepEqual(v6('file:x:', '    name: 1\n'), ['pkg:npm/1@unknown']);
        assert.deepEqual(v6('file:x:', '    name: {toString: 1}\n    version: {toString: 1}\n'), ['pkg:npm/unknown@unknown']);
    });

    test('a lock file that can\'t be read is reported without quoting it', async () => {
        const { generateFromDirectory } = require('../src/pipeline');
        const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sbomix-broken-'));
        const warn = console.warn, seen = [];
        let on, off;
        console.warn = (m) => seen.push(m);
        try {
            fs.writeFileSync(path.join(dir, 'pubspec.lock'), 'packages:\n  lib:\n    url: "https://SECRET@example.com\n  : : [\n');
            fs.writeFileSync(path.join(dir, 'poetry.lock'), '[[package]]\nname = "a"\nurl = "https://SECRET@example.com\n');
            fs.writeFileSync(path.join(dir, 'package-lock.json'), '{"a":SECRET}');
            fs.writeFileSync(path.join(dir, 'pom.xml'), '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version><repositories><repository><id>r</id><url>https://user:SECRET@example.com/m2<');
            on  = await generateFromDirectory(dir, { licenses: false, docker: false, aibom: false });
            off = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false });
        } finally {
            console.warn = warn;
            fs.rmSync(dir, { recursive: true });
        }
        assert.equal(seen.filter((m) => m.includes('Skipped')).length, 2 * 4, seen.join('\n'));
        assert.doesNotMatch(seen.join('\n'), /SECRET/);
        assert.equal(on.stats.vulnDataIncomplete, true, 'what is in them was not checked');
        assert.equal(off.stats.vulnDataIncomplete, false, 'nothing was meant to be checked');
    });

    test('a Composer branch keeps its name', () => {
        const { makePurl } = require('../src/component');
        assert.equal(makePurl('composer', 'a/b', 'dev-feature/login'), 'pkg:composer/a/b@dev-feature/login');
        assert.equal(makePurl('composer', 'a/b', 'dev-x@https://SECRET'), 'pkg:composer/a/b@unknown');
    });
});

test('a gem locked for several platforms is listed once, by its version', () => {
    const fs   = require('node:fs');
    const dir  = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sbomix-gem-'));
    const file = path.join(dir, 'Gemfile.lock');
    try {
        fs.writeFileSync(file, 'GEM\n  specs:\n    nokogiri (1.16.5-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.16.5-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.6.0)\n');
        assert.deepEqual(require('../src/parsers/ruby').parseGemfileLock(file).map((c) => [c.purl, c.dependsOn]),
            [['pkg:gem/nokogiri@1.16.5', ['pkg:gem/racc@1.6.0']], ['pkg:gem/racc@1.6.0', []]]);
    } finally {
        fs.rmSync(dir, { recursive: true });
    }
});

describe('cargo parser', () => {
    test('parses Cargo.lock and returns all packages', () => {
        const comps = parseCargoLock(path.join(FIXTURES, 'Cargo.lock'));
        assert.ok(comps.length >= 4, `expected >=4 components, got ${comps.length}`);
    });

    test('all components have cargo purls', () => {
        const comps = parseCargoLock(path.join(FIXTURES, 'Cargo.lock'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:cargo\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('checksums parsed as SHA-256 hashes', () => {
        const comps = parseCargoLock(path.join(FIXTURES, 'Cargo.lock'));
        const serde = comps.find((c) => c.name === 'serde');
        assert.ok(serde, 'serde not found');
        assert.ok(serde.hashes.length > 0, 'no hash on serde');
        assert.equal(serde.hashes[0].alg, 'SHA-256');
    });

    test('dependency graph: serde depends on serde_derive', () => {
        const comps = parseCargoLock(path.join(FIXTURES, 'Cargo.lock'));
        const serde = comps.find((c) => c.name === 'serde');
        assert.ok(serde.dependsOn.some((p) => p.includes('serde_derive')), 'missing serde -> serde_derive edge');
    });
});

describe('detector', () => {
    test('finds package-lock.json and Cargo.lock in fixtures', () => {
        const found = detect(FIXTURES, { recursive: false });
        const types = found.map((f) => f.type);
        assert.ok(types.includes('npm-lock'), 'package-lock.json not detected');
        assert.ok(types.includes('cargo-lock'), 'Cargo.lock not detected');
    });

    test('skips requirements.txt when poetry.lock present (same dir preference)', () => {
        const found = detect(FIXTURES, { recursive: false });
        const pypiFiles = found.filter((f) => f.ecosystem === 'pypi');
        const ecosystems = pypiFiles.map((f) => f.ecosystem);
        const unique = [...new Set(ecosystems)];
        assert.equal(ecosystems.length, unique.length, 'duplicate ecosystem entries returned');
    });

    test('detects pnpm-lock.yaml', () => {
        const found = detect(FIXTURES, { recursive: false });
        // pnpm-lock.yaml is in fixtures but package-lock.json is preferred
        // Both exist → package-lock.json wins. pnpm should not appear.
        const npmFiles = found.filter((f) => f.ecosystem === 'npm');
        assert.equal(npmFiles.length, 1, 'should return exactly one npm lock file');
        assert.equal(npmFiles[0].type, 'npm-lock', 'package-lock.json should win over pnpm-lock.yaml');
    });

    test('gradle.lockfile preferred over pom.xml in same directory', () => {
        // Both gradle.lockfile and pom.xml are in fixtures — gradle wins
        const found = detect(FIXTURES, { recursive: false });
        const javaFiles = found.filter((f) => f.ecosystem === 'maven');
        assert.equal(javaFiles.length, 1, 'should return exactly one java lock file');
        assert.equal(javaFiles[0].type, 'gradle-lock', 'gradle.lockfile should win over pom.xml');
    });

    test('detects packages.lock.json (.NET)', () => {
        const found = detect(FIXTURES, { recursive: false });
        const nuget = found.find((f) => f.type === 'nuget-lock');
        assert.ok(nuget, 'packages.lock.json should be detected');
    });
});

describe('pnpm parser', () => {
    test('parses pnpm-lock.yaml v6 and returns all packages', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        assert.ok(comps.length >= 4, `expected >=4 components, got ${comps.length}`);
    });

    test('all components have valid npm purls', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:npm\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('jest is marked as dev scope', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        const jest = comps.find((c) => c.name === 'jest');
        assert.ok(jest, 'jest not found');
        assert.equal(jest.scope, 'dev');
    });

    test('transitive dep captured (mime-types via accepts)', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        const mime = comps.find((c) => c.name === 'mime-types');
        assert.ok(mime, 'mime-types (transitive) not found');
    });

    test('dependency graph: express depends on accepts', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        const express = comps.find((c) => c.name === 'express');
        assert.ok(express, 'express not found');
        assert.ok(express.dependsOn.some((p) => p.includes('accepts')),
            'express.dependsOn missing accepts');
    });

    test('integrity hash parsed to SHA-512', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock.yaml'));
        const express = comps.find((c) => c.name === 'express');
        assert.ok(express.hashes.length > 0, 'no hashes on express');
        assert.equal(express.hashes[0].alg, 'SHA-512');
    });
});

describe('maven parser', () => {
    test('parses pom.xml and returns direct dependencies', () => {
        const comps = parsePomXml(path.join(FIXTURES, 'pom.xml'));
        assert.ok(comps.length >= 4, `expected >=4 components, got ${comps.length}`);
    });

    test('all components have valid maven purls', () => {
        const comps = parsePomXml(path.join(FIXTURES, 'pom.xml'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:maven\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('test-scoped deps marked as dev', () => {
        const comps = parsePomXml(path.join(FIXTURES, 'pom.xml'));
        const junit = comps.find((c) => c.name.includes('junit-jupiter'));
        assert.ok(junit, 'junit-jupiter not found');
        assert.equal(junit.scope, 'dev');
    });

    test('resolves ${property} version variables', () => {
        const comps = parsePomXml(path.join(FIXTURES, 'pom.xml'));
        const spring = comps.find((c) => c.name === 'org.springframework/spring-core');
        assert.ok(spring, 'spring-core not found');
        assert.equal(spring.version, '5.3.30', 'property ${spring.version} not resolved');
    });

    test('log4j-core is present with correct version', () => {
        const comps = parsePomXml(path.join(FIXTURES, 'pom.xml'));
        const log4j = comps.find((c) => c.name === 'org.apache.logging.log4j/log4j-core');
        assert.ok(log4j, 'log4j-core not found');
        assert.equal(log4j.version, '2.20.0');
    });
});

describe('gradle parser', () => {
    test('parses gradle.lockfile and returns all packages', () => {
        const comps = parseGradleLock(path.join(FIXTURES, 'gradle.lockfile'));
        assert.ok(comps.length >= 10, `expected >=10 components, got ${comps.length}`);
    });

    test('all components have valid maven purls', () => {
        const comps = parseGradleLock(path.join(FIXTURES, 'gradle.lockfile'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:maven\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('test-only deps marked as dev', () => {
        const comps = parseGradleLock(path.join(FIXTURES, 'gradle.lockfile'));
        const junit = comps.find((c) => c.name.includes('junit/junit'));
        assert.ok(junit, 'junit not found');
        assert.equal(junit.scope, 'dev');
    });

    test('runtime deps marked as required', () => {
        const comps = parseGradleLock(path.join(FIXTURES, 'gradle.lockfile'));
        const jackson = comps.find((c) => c.name.includes('jackson-databind'));
        assert.ok(jackson, 'jackson-databind not found');
        assert.equal(jackson.scope, 'required');
    });

    test('skips comment and empty= lines', () => {
        const comps = parseGradleLock(path.join(FIXTURES, 'gradle.lockfile'));
        assert.ok(comps.every((c) => c.name && c.version), 'some components have missing name or version');
    });
});

describe('.NET parser', () => {
    test('parses packages.lock.json and returns all packages', () => {
        const comps = parsePackagesLock(path.join(FIXTURES, 'packages.lock.json'));
        assert.ok(comps.length >= 5, `expected >=5 components, got ${comps.length}`);
    });

    test('all components have valid nuget purls', () => {
        const comps = parsePackagesLock(path.join(FIXTURES, 'packages.lock.json'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:nuget\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('deduplicates packages across multiple target frameworks', () => {
        const comps = parsePackagesLock(path.join(FIXTURES, 'packages.lock.json'));
        const purls = comps.map((c) => c.purl);
        const unique = new Set(purls);
        assert.equal(purls.length, unique.size, 'duplicate components returned');
    });

    test('dependency graph: Swashbuckle depends on Swagger sub-packages', () => {
        const comps = parsePackagesLock(path.join(FIXTURES, 'packages.lock.json'));
        const swashbuckle = comps.find((c) => c.name === 'Swashbuckle.AspNetCore');
        assert.ok(swashbuckle, 'Swashbuckle.AspNetCore not found');
        assert.ok(swashbuckle.dependsOn.some((p) => p.includes('Swagger')),
            'Swashbuckle should depend on Swagger sub-packages');
    });

    test('SHA-512 content hash stored', () => {
        const comps = parsePackagesLock(path.join(FIXTURES, 'packages.lock.json'));
        const newtonsoft = comps.find((c) => c.name === 'Newtonsoft.Json');
        assert.ok(newtonsoft, 'Newtonsoft.Json not found');
        assert.ok(newtonsoft.hashes.length > 0, 'no hash on Newtonsoft.Json');
        assert.equal(newtonsoft.hashes[0].alg, 'SHA-512');
    });
});

describe('pnpm v9 parser', () => {
    test('parses pnpm-lock-v9.yaml and returns all packages', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        assert.ok(comps.length >= 4, `expected >=4 components, got ${comps.length}`);
    });

    test('all components have valid npm purls', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:npm\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('jest is marked as dev scope', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        const jest = comps.find(c => c.name === 'jest');
        assert.ok(jest, 'jest not found');
        assert.equal(jest.scope, 'dev');
    });

    test('express is marked as required scope', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        const express = comps.find(c => c.name === 'express');
        assert.ok(express, 'express not found');
        assert.equal(express.scope, 'required');
    });

    test('transitive dep captured (mime-types via accepts)', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        assert.ok(comps.find(c => c.name === 'mime-types'), 'mime-types transitive not found');
    });

    test('dependency graph: express depends on accepts', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        const express = comps.find(c => c.name === 'express');
        assert.ok(express.dependsOn.some(p => p.includes('accepts')),
            'express.dependsOn missing accepts');
    });

    test('SHA-512 integrity hash parsed', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-lock-v9.yaml'));
        const express = comps.find(c => c.name === 'express');
        assert.ok(express.hashes.length > 0, 'no hashes on express');
        assert.equal(express.hashes[0].alg, 'SHA-512');
    });
});

describe('Ruby parser', () => {
    test('parses Gemfile.lock and returns all gems', () => {
        const comps = parseGemfileLock(path.join(FIXTURES, 'Gemfile.lock'));
        assert.ok(comps.length >= 8, `expected >=8 components, got ${comps.length}`);
    });

    test('all components have valid gem purls', () => {
        const comps = parseGemfileLock(path.join(FIXTURES, 'Gemfile.lock'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:gem\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('rails is present with correct version', () => {
        const comps = parseGemfileLock(path.join(FIXTURES, 'Gemfile.lock'));
        const rails = comps.find(c => c.name === 'rails');
        assert.ok(rails, 'rails not found');
        assert.equal(rails.version, '7.0.4');
    });

    test('dependency graph: rails depends on actionpack', () => {
        const comps = parseGemfileLock(path.join(FIXTURES, 'Gemfile.lock'));
        const rails = comps.find(c => c.name === 'rails');
        assert.ok(rails.dependsOn.some(p => p.includes('actionpack')),
            'rails.dependsOn missing actionpack');
    });

    test('transitive gem captured (concurrent-ruby via activesupport)', () => {
        const comps = parseGemfileLock(path.join(FIXTURES, 'Gemfile.lock'));
        assert.ok(comps.find(c => c.name === 'concurrent-ruby'), 'concurrent-ruby transitive not found');
    });
});

describe('PHP parser', () => {
    test('parses composer.lock and returns all packages', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        assert.ok(comps.length >= 6, `expected >=6 components, got ${comps.length}`);
    });

    test('all components have valid composer purls', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:composer\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('dev packages marked as dev scope', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        const phpunit = comps.find(c => c.name === 'phpunit/phpunit');
        assert.ok(phpunit, 'phpunit/phpunit not found');
        assert.equal(phpunit.scope, 'dev');
    });

    test('runtime packages marked as required', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        const guzzle = comps.find(c => c.name === 'guzzlehttp/guzzle');
        assert.ok(guzzle, 'guzzlehttp/guzzle not found');
        assert.equal(guzzle.scope, 'required');
    });

    test('dependency graph: guzzle depends on promises and psr7', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        const guzzle = comps.find(c => c.name === 'guzzlehttp/guzzle');
        assert.ok(guzzle.dependsOn.some(p => p.includes('promises')), 'missing guzzle→promises');
        assert.ok(guzzle.dependsOn.some(p => p.includes('psr7')), 'missing guzzle→psr7');
    });

    test('MIT license extracted from packages array field', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        const guzzle = comps.find(c => c.name === 'guzzlehttp/guzzle');
        assert.ok(guzzle.licenses.length > 0, 'no license on guzzle');
        assert.equal(guzzle.licenses[0], 'MIT');
    });

    test('SHA-1 dist hash stored', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        const guzzle = comps.find(c => c.name === 'guzzlehttp/guzzle');
        assert.ok(guzzle.hashes.length > 0, 'no hash on guzzle');
        assert.equal(guzzle.hashes[0].alg, 'SHA-1');
    });

    test('skips php runtime and ext-* pseudo-packages', () => {
        const comps = parseComposerLock(path.join(FIXTURES, 'composer.lock'));
        // 'php' and 'ext-*' are not real packages — they must not appear as components
        assert.ok(!comps.find(c => c.name === 'php'), '"php" should not be a component');
        assert.ok(!comps.find(c => c.name.startsWith('ext-')), 'ext-* should not be components');
        // Confirm they are also absent from all dependsOn edges
        for (const c of comps) {
            assert.ok(!c.dependsOn.some(p => /^pkg:composer\/php@/.test(p)),
                'php pseudo-package purl should not appear in dependsOn');
        }
    });
});

describe('Swift Package.resolved parser', () => {
    test('parses all 4 pins', () => {
        const comps = parseSwiftPackageResolved(path.join(FIXTURES, 'Package.resolved'));
        assert.equal(comps.length, 4, `expected 4, got ${comps.length}`);
    });

    test('purls use pkg:swift/ with host-qualified name', () => {
        const comps = parseSwiftPackageResolved(path.join(FIXTURES, 'Package.resolved'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:swift\/github\.com\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('name is host-qualified (github.com/apple/swift-algorithms)', () => {
        const comps = parseSwiftPackageResolved(path.join(FIXTURES, 'Package.resolved'));
        const alg = comps.find(c => c.name === 'github.com/apple/swift-algorithms');
        assert.ok(alg, 'missing swift-algorithms');
        assert.equal(alg.version, '1.2.0');
    });

    test('git SHA stored as SHA-1 hash', () => {
        const comps = parseSwiftPackageResolved(path.join(FIXTURES, 'Package.resolved'));
        for (const c of comps) {
            assert.ok(c.hashes.length > 0, `no hash on ${c.name}`);
            assert.equal(c.hashes[0].alg, 'SHA-1');
            assert.match(c.hashes[0].content, /^[0-9a-f]{40}$/,
                `hash not a 40-char hex: ${c.hashes[0].content}`);
        }
    });

    test('a pin on a branch has no version', () => {
        const comps = parseSwiftPackageResolved(path.join(FIXTURES, 'Package.resolved'));
        assert.equal(comps.find(c => c.name.includes('branch-pinned')).version, 'unknown');
    });
});

describe('Dart pubspec.lock parser', () => {
    test('parses hosted packages (excludes sdk source)', () => {
        const comps = parsePubspecLock(path.join(FIXTURES, 'pubspec.lock'));
        // flutter (source: sdk) must be excluded
        assert.ok(!comps.find(c => c.name === 'flutter'), 'flutter sdk should be excluded');
        assert.ok(comps.length >= 4, `expected >=4 comps, got ${comps.length}`);
    });

    test('purls use pkg:pub/', () => {
        const comps = parsePubspecLock(path.join(FIXTURES, 'pubspec.lock'));
        for (const c of comps) {
            assert.match(c.purl, /^pkg:pub\/.+@.+$/, `invalid purl: ${c.purl}`);
        }
    });

    test('dev dependency (flutter_lints) has scope optional', () => {
        const comps = parsePubspecLock(path.join(FIXTURES, 'pubspec.lock'));
        const lints = comps.find(c => c.name === 'flutter_lints');
        assert.ok(lints, 'missing flutter_lints');
        assert.equal(lints.scope, 'optional');
    });

    test('runtime dependency (http) has scope required', () => {
        const comps = parsePubspecLock(path.join(FIXTURES, 'pubspec.lock'));
        const http = comps.find(c => c.name === 'http');
        assert.ok(http, 'missing http');
        assert.equal(http.scope, 'required');
        assert.equal(http.version, '1.1.0');
    });

    test('SHA-256 hash stored from description.sha256', () => {
        const comps = parsePubspecLock(path.join(FIXTURES, 'pubspec.lock'));
        const http = comps.find(c => c.name === 'http');
        assert.ok(http.hashes.length > 0, 'no hash on http');
        assert.equal(http.hashes[0].alg, 'SHA-256');
        assert.ok(http.hashes[0].content.length > 0, 'empty hash content');
    });
});

describe('yarn Berry (v2+) parser', () => {
    test('parses the YAML-based Berry lockfile (was previously skipped -> 0 components)', () => {
        const comps = parseYarnLock(path.join(FIXTURES, 'yarn-berry.lock'));
        const names = comps.map((c) => c.name);
        assert.ok(names.includes('lodash'), 'lodash not parsed from Berry lock');
        assert.ok(names.includes('@babel/core'), 'scoped @babel/core not parsed from Berry lock');
    });

    test('resolves version + purl from the resolution field', () => {
        const comps = parseYarnLock(path.join(FIXTURES, 'yarn-berry.lock'));
        const lodash = comps.find((c) => c.name === 'lodash');
        assert.equal(lodash.version, '4.17.21');
        assert.match(lodash.purl, /^pkg:npm\/lodash@4\.17\.21$/);
    });

    test('skips the project\'s own @workspace: package', () => {
        const comps = parseYarnLock(path.join(FIXTURES, 'yarn-berry.lock'));
        assert.ok(!comps.some((c) => c.name === 'sbomix-fixture'), 'workspace package should not be a dependency');
    });
});

describe('pnpm multi-document lockfile', () => {
    test('merges packages across concatenated YAML documents (was previously a crash)', () => {
        const comps = parsePnpmLock(path.join(FIXTURES, 'pnpm-multidoc.yaml'));
        const names = comps.map((c) => c.name);
        assert.ok(names.includes('lodash'), 'lodash (doc 1) missing');
        assert.ok(names.includes('is-odd'), 'is-odd (doc 2) missing — documents not merged');
    });
});
