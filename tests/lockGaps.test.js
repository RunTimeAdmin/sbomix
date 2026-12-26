'use strict';

// Whatever a parser can't read or find a version for is listed as "unknown". It then counts
// as not checked, so the scan doesn't look complete.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { parseLockFile } = require('../src/parsers/index');

const TYPES = {
    'go.mod': 'go-modules', 'requirements.txt': 'requirements', 'Pipfile.lock': 'pipfile-lock', 'pom.xml': 'maven-pom',
    'gradle.lockfile': 'gradle-lock', 'Gemfile.lock': 'gemfile-lock', 'Package.resolved': 'swift-lock', 'pubspec.lock': 'pubspec-lock',
    'packages.lock.json': 'nuget-lock', 'composer.lock': 'composer-lock', 'pnpm-lock.yaml': 'pnpm-lock',
    'package-lock.json': 'npm-lock', 'yarn.lock': 'yarn-lock',
};

/** Components of the first file. `files` is { name: text }. */
function parse(files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-gaps-'));
    const { warn } = console;
    const write = process.stderr.write;
    console.warn = () => {};
    process.stderr.write = () => true;
    try {
        for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
        const [name] = Object.keys(files);
        return parseLockFile({ type: TYPES[name], path: path.join(dir, name) });
    } finally {
        console.warn = warn;
        process.stderr.write = write;
        fs.rmSync(dir, { recursive: true });
    }
}
const list = (files) => parse(files).map((c) => `${c.name}@${c.version}`);
const NOT_READ = 'unknown@unknown';

describe('Go modules', () => {
    const sum = [
        'github.com/a/direct v1.2.0 h1:AAAA=', 'github.com/a/direct v1.2.0/go.mod h1:BBBB=',
        'github.com/a/direct v1.1.0 h1:CCCC=',
        'github.com/b/indirect v0.3.0 h1:DDDD=', 'github.com/b/indirect v0.3.0/go.mod h1:EEEE=',
        'github.com/c/graph v2.0.0+incompatible/go.mod h1:FFFF=', '',
    ].join('\n');
    const mod = (go, rest = '') => `module example.com/app\n\ngo ${go}\n\nrequire github.com/a/direct v1.2.0\n${rest}`;

    test('go.mod is the whole list since Go 1.17', () => {
        for (const go of ['1.17', '1.21.3', '1.27rc1']) {
            const comps = parse({ 'go.mod': mod(go, 'require (\n\tgithub.com/b/indirect v0.3.0 // indirect\n)\n'), 'go.sum': sum });
            assert.deepEqual(comps.map((c) => c.purl), ['pkg:golang/github.com/a/direct@v1.2.0', 'pkg:golang/github.com/b/indirect@v0.3.0'], go);
            assert.deepEqual(comps[0].hashes, [{ alg: 'SHA-256', content: 'AAAA=' }]);
        }
        assert.deepEqual(list({ 'go.mod': mod('1.22') }), ['github.com/a/direct@v1.2.0'], 'without a go.sum');
    });

    test('before that, go.sum has the indirect ones', () => {
        for (const go of ['1.16', '1.9']) {
            assert.deepEqual(list({ 'go.mod': mod(go), 'go.sum': sum }), ['github.com/a/direct@v1.2.0', 'github.com/b/indirect@v0.3.0'], go);
        }
        assert.deepEqual(list({ 'go.mod': mod('1.16') }), ['github.com/a/direct@v1.2.0', NOT_READ]);
        assert.deepEqual(list({ 'go.mod': mod('1.16'), 'go.sum': `${sum}<<<<<<< HEAD\n` }).at(-1), NOT_READ);
        assert.deepEqual(list({ 'go.mod': 'module example.com/app\n' }), []);
    });

    test('replace', () => {
        const replaced = (to) => list({ 'go.mod': mod('1.22', `replace ${to}\n`), 'go.sum': sum });
        assert.deepEqual(replaced('github.com/a/direct => github.com/fork/direct v1.2.9'), ['github.com/fork/direct@v1.2.9']);
        assert.deepEqual(replaced('github.com/a/direct v1.2.0 => github.com/fork/direct v1.2.9'), ['github.com/fork/direct@v1.2.9']);
        assert.deepEqual(replaced('github.com/a/direct v1.1.0 => github.com/fork/direct v1.2.9'), ['github.com/a/direct@v1.2.0'], 'another version');
        assert.deepEqual(replaced('(\n\tgithub.com/a/direct => ./third_party/direct\n)'), ['github.com/a/direct@unknown'], 'a changed copy');
    });

    test('modules in a folder', () => {
        const inFolder = (main, name, version, go = '1.22') => list({ 'go.mod': `module ${main}\ngo ${go}\nrequire ${name} ${version}\nreplace ${name} => ./x\n`, 'go.sum': '' });
        const noRelease = 'v0.0.0-00010101000000-000000000000';   // what Go writes if the folder came first
        for (const [main, name, version] of [['example.com/app', 'example.com/app/lib', noRelease], ['github.com/a/b/cmd/x', 'github.com/a/b/lib', noRelease], ['github.com/a/b', 'github.com/a/b', 'v1.0.0'],
            ['app', 'app/lib', noRelease], ['github.com/a/b', 'lib', noRelease], ['k8s.io/kubernetes', 'k8s.io/api', 'v0.0.0']]) {
            assert.deepEqual(inFolder(main, name, version), [], `${main} ${name}`);
        }
        for (const [main, name] of [['github.com/a/b', 'github.com/a/c'], ['github.com/a/b', 'github.com/a/b2'], ['codeberg.org/a/b', 'codeberg.org/a/c'], ['golang.org/x/tools', 'golang.org/x/net'], ['example.com/app', 'example.com/app2'], ['example.com/app', 'golang.org/x/net']]) {
            assert.deepEqual(inFolder(main, name, noRelease), [`${name}@unknown`], `${main} ${name}`);
        }

        const old = (rest, go) => list({ 'go.mod': mod(go, rest), 'go.sum': sum });
        const folders = 'replace (\n\tgithub.com/x/y => ./y\n\tgithub.com/x/z v1.0.0 => ../z\n\texample.com/app/lib => ./lib\n\tgithub.com/x/w => github.com/x/w2 v1.0.0\n)\n';
        assert.deepEqual(old(folders, '1.16'), ['github.com/a/direct@v1.2.0', 'github.com/b/indirect@v0.3.0', 'github.com/x/y@unknown', 'github.com/x/z@unknown'], 'they can be indirect modules');
        assert.deepEqual(old(folders, '1.17'), ['github.com/a/direct@v1.2.0']);
    });

    test('the file format', () => {
        const text = '// a comment\r\nmodule "example.com/app"\r\ngo 1.22 // here too\r\ntoolchain go1.27.5\r\nrequire(\r\n\t"github.com/a/direct" v1.2.0//indirect\r\n\r\n) // end\r\n'
            + 'exclude github.com/a/direct v1.0.0\r\nretract [v1.0.0, v1.1.0]\r\ntool (\r\n\tgithub.com/x/y\r\n)\r\nrequire ()\r\n';
        assert.deepEqual(list({ 'go.mod': text }), ['github.com/a/direct@v1.2.0']);
        for (const odd of ['<<<<<<< HEAD', '=======', 'require github.com/x/y', 'require ( github.com/x/y v1.0.0 )', 'require (', 'some text']) {
            assert.deepEqual(list({ 'go.mod': mod('1.22', `${odd}\n`) }), ['github.com/a/direct@v1.2.0', NOT_READ], odd);
        }
        assert.deepEqual(list({ 'go.mod': mod('1.22', 'require (\n<<<<<<< HEAD\n\tgithub.com/x/y v1.0.0\n=======\n\tgithub.com/x/y v1.1.0\n>>>>>>> main\n)\n') }),
            ['github.com/a/direct@v1.2.0', 'github.com/x/y@v1.0.0', 'github.com/x/y@v1.1.0', NOT_READ], 'a merge conflict');
    });
});

describe('requirements.txt', () => {
    const req = (text) => list({ 'requirements.txt': text });

    test('only == gives a version', () => {
        for (const line of ['django==4.2.1', 'django == 4.2.1', 'django (==4.2.1)', 'django[bcrypt,argon2]==4.2.1', 'django===4.2.1', 'django==4.2.1,<5', 'django>=4,==4.2.1',
            'django==4.2.1 ; python_version >= "3.8"', 'django==4.2.1  # why', 'django==4.2.1 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb', 'django==\\\n4.2.1', 'django==4.2.1 --hash=sha256:aa',
            '-e django==4.2.1', 'django=4.2.1=py38_0', '\ufeffdjango==4.2.1\r', '# django==1.0 \\\ndjango==4.2.1']) {
            assert.deepEqual(req(`${line}\n`), ['django@4.2.1'], line);
        }
        for (const line of ['django', 'django \\\n    --hash=sha256:aa', 'django>=4 \\\n-e git+https://example.com/x.git#egg=x', 'django<4.2.1', 'django>=4.2.1', 'django~=4.2.1', 'django!=4.2.1', 'django==4.2.*', 'django>=4,<5', 'django[argon2]', 'django;python_version>"3"',
            'django @ https://SECRET@example.com/django-4.2.1.zip', 'git+https://SECRET@github.com/django/django@4.2.1#egg=django', '-e git+https://SECRET@github.com/django/django.git#subdirectory=x&egg=django']) {
            assert.deepEqual(req(`${line}\n`), ['django@unknown'], line);
        }
    });

    test('lines that name no package', () => {
        const none = '\n# note\n--index-url https://SECRET@example.com/simple --extra-index-url https://example.com\n-i x\n-c constraints.txt\n--no-binary :all:\n--require-hashes\n--no-require-hashes\n--only-final=:all:\n--all-releases x\n--find-links "./my wheels"\n-e .\n-e file:.\n.[dev]\n-e ../lib\n./lib ; python_version > "3"\n';
        assert.deepEqual(req(none), []);
        for (const line of ['-r other.txt', '--requirement=other.txt', '--pre -r other.txt', '-rother.txt', '--pre "-r" other.txt', "--pre '-rother.txt'", '--pre \\-r other.txt', '--pre --requirem other.txt', '--pre -e ./x', '--edit ./x.zip',
            './vendor/x.tbz', './vendor/x.txz', './vendor/x.tlz', './vendor/x.tar.lzma', './vendor/x.tar.bz2', '<<<<<<< HEAD', '=======', 'https://SECRET@example.com/x.whl', './vendor/x.whl', '-e ./vendor/x.tar.gz', 'django 4.2.1', 'some text',
            'django==${VERSION}', '--what', '- django==4.2.1', '# note\u001cdjango==1.0']) {
            assert.deepEqual(req(`${line}\n${line}\nflask==3.0.0\n`), ['flask@3.0.0', NOT_READ], line);
        }
        assert.deepEqual(req('# note\u2028django==4.2.1'), ['django@4.2.1'], 'pip ends the line here');
        for (const comment of ['# -*- coding: utf-7 -*-', '\n# vim: set fileencoding=utf_16 :', '#\rcoding: utf-7']) {
            assert.deepEqual(req(`${comment}\n# +AAo-evil==1.0\nflask==3.0.0\n`), ['flask@3.0.0', NOT_READ], comment);
        }
        for (const comment of ['# -*- coding: utf-8 -*-', '# coding=UTF8', '\n\n# coding: utf-7', 'x-coding==1.0 # coding: x']) {
            assert.ok(!req(`${comment}\nflask==3.0.0\n`).includes(NOT_READ), comment);
        }
        assert.ok(list({ 'requirements.txt': Buffer.from('\ufeffdjango==4.2.1\n', 'utf16le') }).includes(NOT_READ));
    });

    test('long lines', () => {
        const n = 200_000;
        const lines = [`a${' '.repeat(n)}x`, `a${'='.repeat(n)}`, `a${'<'.repeat(n)}x`, `${'a.'.repeat(n)}!`, `a${'['.repeat(n)}`, `a==1${' '.repeat(n)}x`, `${' #'.repeat(n)}`, `a${'\\'.repeat(n)}x`, `a://${'#'.repeat(n)}`, `-i ${' -'.repeat(n)}`, 'a\\\n'.repeat(n)];
        for (const line of lines) {
            const start = Date.now();
            req(line);
            assert.ok(Date.now() - start < 1000, `${line.slice(0, 10)} took ${Date.now() - start} ms`);
        }
    });
});

test('Pipfile.lock', () => {
    const lock = { default: { a: { version: '==1.0' }, b: { version: '*' }, c: { git: 'https://SECRET@example.com/c.git', ref: 'abc' }, d: { editable: true, path: '.' }, e: { path: './vendor/e.whl' } }, develop: { f: { version: '==2.0' } } };
    assert.deepEqual(list({ 'Pipfile.lock': JSON.stringify(lock) }), ['a@1.0', 'b@unknown', 'c@unknown', 'e@unknown', 'f@2.0']);
    assert.deepEqual(list({ 'Pipfile.lock': JSON.stringify({ default: { a: { path: './vendor/a.txz' }, b: { path: './b' } } }) }), ['a@unknown']);
    const categories = { _meta: { sources: [{ name: 'pypi' }] }, default: { a: { version: '==1.0' } }, develop: { b: { version: '==1.0' } }, docs: { c: { version: '==1.0' } }, constructor: { d: { version: '==1.0' } } };
    assert.deepEqual(parse({ 'Pipfile.lock': JSON.stringify(categories) }).map((c) => [c.name, c.scope]), [['a', 'required'], ['b', 'dev'], ['c', 'optional'], ['d', 'optional']]);
    assert.deepEqual(list({ 'Pipfile.lock': JSON.stringify({ default: null, docs: null, develop: { b: { version: '==1.0' } } }) }), ['b@1.0']);
});

test('pom.xml', () => {
    const dep = (fields) => `<dependency>${Object.entries(fields).map(([k, v]) => `<${k}>${v}</${k}>`).join('')}</dependency>`;
    const pom = (deps, rest = '') => list({ 'pom.xml': `<?xml version="1.0"?>\n<project><parent><groupId>org.me</groupId><artifactId>parent</artifactId><version>3.10</version></parent><artifactId>app</artifactId>${rest}<dependencies>${deps}</dependencies></project>` });
    const g = 'org.x', a = 'lib';
    assert.deepEqual(pom(dep({ groupId: g, artifactId: a, version: '2.10' })), ['org.x/lib@2.10']);
    assert.deepEqual(pom(dep({ groupId: g, artifactId: a, version: '${x}' }), '<properties><x>1.20</x></properties>'), ['org.x/lib@1.20']);
    assert.deepEqual(pom(dep({ groupId: g, artifactId: a })), ['org.x/lib@unknown'], 'set by the parent');
    assert.deepEqual(pom(dep({ groupId: g, artifactId: a, version: '${x}' })), ['org.x/lib@unknown']);
    assert.deepEqual(pom(dep({ groupId: g, artifactId: a, version: '1.${x}' })), ['org.x/lib@unknown']);
    assert.deepEqual(pom(dep({ groupId: '${project.groupId}', artifactId: a, version: '${project.version}' })), ['org.me/lib@3.10'], 'from the parent');
    assert.deepEqual(pom(dep({ artifactId: a, version: '1' })), [NOT_READ]);
    assert.deepEqual(pom(`${dep({ groupId: g, artifactId: a, version: '1.0' })}\n<<<<<<< HEAD\n`), ['org.x/lib@1.0', NOT_READ]);
    assert.deepEqual(pom(dep({ groupId: g, artifactId: 'log4j&#45;core', version: '2.14&#x2E;1' })), ['org.x/log4j-core@2.14.1']);
    // Only "[1.2]" names one version.
    for (const [version, listed] of [['[1.2]', '1.2'], ['[1.2,2.0)', 'unknown'], ['(,1.0],[1.2,)', 'unknown'], ['[1.2,1.2]', 'unknown'], ['LATEST', 'unknown'], ['RELEASE', 'unknown'], ['1.2-RELEASE', '1.2-RELEASE']]) {
        assert.deepEqual(pom(dep({ groupId: g, artifactId: a, version })), [`org.x/lib@${listed}`], version);
    }
    assert.throws(() => pom('').concat(list({ 'pom.xml': 'some text' })), /not a pom.xml/);
});

describe('pom.xml: managed versions and profiles', () => {
    test('long values are not repeated for every profile', () => {
        const long     = 'x'.repeat(10_000);
        const profiles = Array.from({ length: 200 }, (_, i) => profile(`<properties><y>${i}</y></properties>`));
        const start    = Date.now();
        const comps    = pom(props(long) + deps(...Array.from({ length: 500 }, (_, i) => dep(`a${i}`, '${x}${y}'))), ...profiles);
        assert.equal(comps.length, 500);
        assert.ok(comps.every((c) => c.version === 'unknown'));
        assert.equal(names(pom(props('1'.repeat(100)) + deps(dep('a', '${x}'.repeat(60)))))[0], 'g/a@unknown');
        assert.ok(Date.now() - start < 5000, `${Date.now() - start} ms`);
    });

    test('a file with very many profiles is read up to a limit', () => {
        const many  = (n, xml) => Array.from({ length: n }, (_, i) => xml(i)).join('');
        const start = Date.now();
        const comps = pom(managed(many(5000, (i) => dep(`m${i}`, '1'))) + deps(dep('m1')), ...Array.from({ length: 5000 }, (_, i) => profile(deps(dep(`p${i}`, '1')))));
        assert.equal(comps[0].name, 'g/m1');
        assert.equal(comps.at(-1).name, 'unknown');
        assert.ok(Date.now() - start < 5000, `${Date.now() - start} ms`);
    });

    const dep     = (id, version, rest = '') => `<dependency><groupId>g</groupId><artifactId>${id}</artifactId>${version ? `<version>${version}</version>` : ''}${rest}</dependency>`;
    const deps    = (...all) => `<dependencies>${all.join('')}</dependencies>`;
    const managed = (...all) => `<dependencyManagement>${deps(...all)}</dependencyManagement>`;
    const props   = (x) => `<properties><x>${x}</x></properties>`;
    const profile = (body, isDefault) => `<profile>${isDefault ? '<activation><activeByDefault>true</activeByDefault></activation>' : ''}${body}</profile>`;
    const pom     = (body, ...profiles) => parse({ 'pom.xml': `<project>${body}<profiles>${profiles.join('')}</profiles></project>` });
    const names   = (comps) => comps.map((c) => `${c.name}@${c.version}`);
    const scoped  = (comps) => comps.map((c) => `${c.name}@${c.version} ${c.scope}`);
    const TESTS   = '<type>test-jar</type>', NATIVE = '<classifier>native</classifier>';

    test('a version goes with its type and classifier', () => {
        const all = managed(dep('a', '2.14.1'), dep('a', '2.17.1', TESTS), dep('a', '2.15.0', NATIVE));
        assert.deepEqual(names(pom(all + deps(dep('a')))), ['g/a@2.14.1']);
        assert.deepEqual(names(pom(all + deps(dep('a', '', '<type>jar</type>')))), ['g/a@2.14.1']);
        assert.deepEqual(names(pom(all + deps(dep('a', '', TESTS), dep('a', '', NATIVE)))), ['g/a@2.17.1', 'g/a@2.15.0']);
        assert.deepEqual(names(pom(managed(dep('a', '2.17.1', TESTS)) + deps(dep('a')))), ['g/a@unknown'], 'only the test-jar has one');
        assert.deepEqual(names(pom(managed(dep('a', '1'), dep('a', '2')) + deps(dep('a')))), ['g/a@1', 'g/a@2'], 'which one counts depends on the parent');
        assert.deepEqual(names(pom(managed(dep('a', '1'), dep('a', '1')) + deps(dep('a')))), ['g/a@1']);
        assert.deepEqual(names(pom(managed(dep('a', '2.17.1')) + deps(dep('a', '${set.by.parent}')))), ['g/a@unknown'], 'Maven uses the version of the dependency itself');
    });

    test('dependencies of a profile', () => {
        assert.deepEqual(scoped(pom(deps(dep('a', '1')), profile(deps(dep('b', '2')), true), profile(deps(dep('c', '3'), dep('d', '4', '<scope>test</scope>'))))),
            ['g/a@1 required', 'g/b@2 required', 'g/c@3 optional', 'g/d@4 dev']);
        assert.deepEqual(names(pom('', profile(deps(dep('b')), true), profile(deps(dep('c'))))), ['g/b@unknown', 'g/c@unknown']);
        assert.deepEqual(names(pom('', profile('<build><plugins><plugin>' + deps(dep('b', '1')) + '</plugin></plugins></build>', true), profile(''))), []);
        assert.deepEqual(scoped(pom(deps(dep('a', '1', '<scope>provided</scope>')), profile(deps(dep('a', '1'))))), ['g/a@1 optional'], 'listed once');
        assert.deepEqual(scoped(pom(deps(dep('a', '1', '<scope>test</scope>')), profile(deps(dep('a', '1'))), profile(deps(dep('a', '1')), true))), ['g/a@1 required']);
    });

    test('versions a profile sets', () => {
        const base = props('1') + managed(dep('a', '${x}')) + deps(dep('a'));
        assert.deepEqual(names(pom(base)), ['g/a@1']);
        assert.deepEqual(scoped(pom(base, profile(props('2'), true))), ['g/a@2 required', 'g/a@1 optional'], 'the default is off when another profile is on');
        assert.deepEqual(scoped(pom(base, profile(managed(dep('a', '3')), true))), ['g/a@3 required', 'g/a@1 optional']);
        assert.deepEqual(scoped(pom(base, profile(props('2')))), ['g/a@1 required', 'g/a@2 optional'], 'a profile can be on because of the JDK');
        assert.deepEqual(scoped(pom(props('1'), profile(props('2'), true), profile(deps(dep('b', '${x}'))))), ['g/b@1 optional'], 'read without the default');
        assert.deepEqual(names(pom(base, profile(props('2'), true), profile(props('3'), true))), ['g/a@3', 'g/a@1', 'g/a@2'], 'the last one goes first, and each can be on alone');
        assert.deepEqual(names(pom(deps(dep('a', '${x}')), profile(props('2'), true), profile(props('3')))), ['g/a@2', 'g/a@unknown', 'g/a@3'], 'no value without a profile');
        assert.deepEqual(names(pom('<parent><version>9</version></parent>' + deps(dep('a')), profile(managed(dep('a', '2')), true), profile(props('3')))), ['g/a@2', 'g/a@unknown'], 'the parent has the version');
        assert.deepEqual(names(pom(base, profile('<properties><x>${old}</x></properties>'))), ['g/a@1', 'g/a@unknown'], 'a property set to another');
        const twice = '<properties><x>2.17.1</x><x>2.14.1</x><y a="b">3</y></properties>';
        assert.deepEqual(names(pom(twice + deps(dep('a', '${x}'), dep('b', '${y}')))), ['g/a@2.14.1', 'g/b@3'], 'set twice, or with an attribute');
        assert.deepEqual(names(pom(deps(dep('a_${x}')) + props('1') + managed(dep('a_${x}', '5')), profile(props('2')))), ['g/a_1@5', 'g/a_2@5'], 'a property in the name');
        assert.deepEqual(names(pom(base, profile(props('2') + deps(dep('a'))), profile(managed(dep('a', '3')) + deps(dep('a'))))), ['g/a@1', 'g/a@2', 'g/a@3'], 'each with its own');
    });
});

test('gradle.lockfile', () => {
    const ok = '# comment\norg.x:lib:2.10=compileClasspath,runtimeClasspath\n';
    assert.deepEqual(list({ 'gradle.lockfile': `${ok}empty=\n` }), ['org.x/lib@2.10']);
    assert.deepEqual(list({ 'gradle.lockfile': `${ok}empty=annotationProcessor,x\n` }), ['org.x/lib@2.10']);
    for (const odd of ['=======', '<<<<<<< HEAD', 'org.x:lib2:1.0', 'org.x:lib2=a', 'org.x:lib2:=a', 'some text']) {
        assert.deepEqual(list({ 'gradle.lockfile': `${ok}${odd}\n` }), ['org.x/lib@2.10', NOT_READ], odd);
    }
});

test('Gemfile.lock', () => {
    const ok = 'GIT\n  remote: https://github.com/a/b.git\n  revision: abc\n  specs:\n    b (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.7)\n';
    const end = '\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  b!\n  rack (~> 2.2)\n\nCHECKSUMS\n  rack (2.2.7) sha256=aa\n\nRUBY VERSION\n   ruby 3.3.0p0\n\nBUNDLED WITH\n   2.5.3\n';
    assert.deepEqual(list({ 'Gemfile.lock': ok + end }), ['b@0.1.0', 'rack@2.2.7']);
    assert.deepEqual(list({ 'Gemfile.lock': (ok + end).replace(/\n/g, '\r\n') }), ['b@0.1.0', 'rack@2.2.7']);
    for (const odd of ['    puma', '    puma (= 5.0)', '<<<<<<< HEAD', '=======', 'some text']) {
        assert.deepEqual(list({ 'Gemfile.lock': `${ok}${odd}\n${end}` }), ['b@0.1.0', 'rack@2.2.7', NOT_READ], odd);
    }
    const start = Date.now();
    list({ 'Gemfile.lock': `${ok}    a${' '.repeat(200_000)}x\n    ${'a ('.repeat(100_000)}\n` });
    assert.ok(Date.now() - start < 1000, `${Date.now() - start} ms`);
});

test('Package.resolved, pubspec.lock, packages.lock.json and composer.lock', () => {
    const swift = (pin) => list({ 'Package.resolved': JSON.stringify({ pins: [{ identity: 'x', ...pin }], version: 3 }) });
    assert.deepEqual(swift({ location: 'https://github.com/a/x.git', state: { branch: 'main', revision: 'abc' } }), ['github.com/a/x@unknown']);
    assert.deepEqual(swift({ location: 'git@github.com:a/x.git', state: { version: '1.0.0' } }), ['github.com/a/x@1.0.0']);
    assert.deepEqual(swift({ location: '/home/me/x', state: { version: '1.0.0' } }), ['x@1.0.0']);
    assert.deepEqual(swift({ identity: 'mona.LinkedList', kind: 'registry', location: '', state: { version: '1.2.0' } }), ['mona.LinkedList@1.2.0']);

    assert.deepEqual(list({ 'pubspec.lock': 'packages:\n  a:\n    source: hosted\n    version: "1.10"\n  b:\n    source: git\n    version: "2.0.0"\n  c:\n    source: path\n    version: "0.0.1"\n  flutter:\n    source: sdk\n    version: "0.0.0"\n  d:\n    source: git\n' }),
        ['a@1.10', 'b@2.0.0', 'd@unknown']);

    assert.deepEqual(list({ 'packages.lock.json': JSON.stringify({ version: 1, dependencies: { net8: { A: { type: 'Direct', resolved: '1.0.0' }, b: { type: 'Project' }, C: { type: 'Direct' } } } }) }), ['A@1.0.0', 'C@unknown']);
    assert.deepEqual(list({ 'composer.lock': JSON.stringify({ packages: [{ name: 'a/b', version: 'v1.0.0' }, { name: 'a/c' }] }) }), ['a/b@1.0.0', 'a/c@unknown']);
});

describe('pnpm 7 and older', () => {
    const v5 = (packages, version = '5.4') => parse({ 'pnpm-lock.yaml': `lockfileVersion: ${version}\n\npackages:\n\n${packages}` });
    const entry = (key, rest = '') => `  '${key}':\n    resolution: {integrity: sha512-aaaa}\n    dev: false\n${rest}`;
    const names = (comps) => comps.map((c) => `${c.name}@${c.version}`);

    test('keys', () => {
        for (const key of ['/@s/p/1.2.3', '/@s/p/1.2.3_react@17.0.2', '/@s/p/1.2.3_@babel+core@7.0.0', '/@s/p/1.2.3_abcdef0123', '/@s/p/1.2.3/react@17.0.2']) {
            assert.deepEqual(names(v5(entry(key))), ['@s/p@1.2.3'], key);
        }
        assert.deepEqual(names(v5(entry('/p/1.2.3-rc.1+build'), "'5.3-inlineSpecifiers'")), ['p@1.2.3-rc.1+build']);
        const fields = '    name: p\n    version: 1.2.3\n';
        for (const key of ['npm.example.com/p/1.2.3', 'npm.example.com/p/1.2.3_react@17.0.2', 'github.com/a/p/0123abc', 'file:../p', '@codeload.github.com/a/p/tar.gz/0123abc']) {
            assert.deepEqual(names(v5(entry(key, fields))), ['p@1.2.3'], key);
        }
        for (const key of ['@example.com/p/1.2.3.tgz', '@example.com/p/1.2.3']) {
            assert.deepEqual(names(v5(entry(key, fields))), ['p@1.2.3'], key);
            assert.deepEqual(names(v5(entry(key.replace('/p/', '/SECRET/')))), [NOT_READ], key);
        }
        assert.deepEqual(names(v5(entry('/minimist/1.2.5', fields))), ['p@unknown'], 'the key says something else');
        assert.deepEqual(names(v5(entry('npm.example.com/SECRET/a/b/c'))), [NOT_READ]);
    });

    test('dependencies and dev packages', () => {
        const comps = v5(entry('/a/1.0.0', '    dependencies:\n      b: 2.0.0_c@3.0.0\n      alias: /@s/c/3.0.0\n') + entry('/b/2.0.0_c@3.0.0') + entry('/@s/c/3.0.0').replace('dev: false', 'dev: true'));
        assert.deepEqual(comps.map((c) => [c.name, c.scope, c.dependsOn]), [['a', 'required', ['pkg:npm/b@2.0.0', 'pkg:npm/%40s%2Fc@3.0.0']], ['b', 'required', []], ['@s/c', 'dev', []]]);
    });
});

test('a pnpm entry is listed by the tarball it installs', () => {
    const tarball = 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz';
    for (const [version, key] of [['5.4', '/ms/2.1.3'], ["'6.0'", '/ms@2.1.3'], ["'9.0'", 'ms@2.1.3']]) {
        const lock = (link) => list({ 'pnpm-lock.yaml': `lockfileVersion: ${version}\n\npackages:\n\n  ${key}:\n    resolution: {integrity: sha512-aaaa, tarball: ${link}}\n` });
        assert.deepEqual(lock(tarball), ['minimist@1.2.5', 'ms@2.1.3'], version);
        assert.deepEqual(lock('https://registry.npmjs.org/ms/-/ms-2.1.3.tgz'), ['ms@2.1.3'], version);
        assert.deepEqual(lock('https://npm.pkg.github.com/download/ms/2.1.3/0123abc'), ['ms@2.1.3'], version);
    }
    assert.deepEqual(list({ 'pnpm-lock.yaml': `lockfileVersion: '9.0'\n\npackages:\n\n  minimist@${tarball}:\n    resolution: {tarball: ${tarball}}\n    version: 1.2.5\n` }), ['minimist@1.2.5']);
});

describe('package-lock.json and yarn.lock', () => {
    const npm = (lock) => list({ 'package-lock.json': JSON.stringify(lock) });

    test('entries without a version, or in an odd folder', () => {
        const v3 = (key, pkg) => npm({ lockfileVersion: 3, packages: { '': {}, [key]: pkg } });
        assert.deepEqual(v3('node_modules/lib', { resolved: 'git+ssh://git@github.com/a/lib.git#abc' }), ['lib@unknown']);
        assert.deepEqual(v3('node_modules/lib', {}), ['lib@unknown']);
        assert.deepEqual(v3('node_modules/lib', { link: true, resolved: 'packages/lib' }), []);
        assert.deepEqual(v3('packages/lib', {}), ['lib@unknown'], 'one of the project\'s own');
        for (const key of ['node_modules/./minimist', 'node_modules/x/../minimist', 'node_modules/minimist/.', 'node_modules\\minimist', 'x\\..\\node_modules\\minimist']) {
            assert.deepEqual(v3(key, { version: '1.2.5' }).map((p) => p.endsWith('@unknown')), [true], key);
        }
        assert.deepEqual(npm({ lockfileVersion: 1, dependencies: { lib: {} } }), ['lib@unknown']);
    });

    test('npm 7 and later read `packages` whatever the version is', () => {
        const packages = { 'node_modules/a': { version: '1.0.0' } }, dependencies = { b: { version: '2.0.0' } };
        assert.deepEqual(npm({ lockfileVersion: 1, packages, dependencies }), ['a@1.0.0', 'b@2.0.0']);
        assert.deepEqual(npm({ packages }), ['a@1.0.0']);
        assert.deepEqual(npm({ lockfileVersion: 2, packages, dependencies }), ['a@1.0.0']);
    });

    test('Berry: only the project\'s own packages are left out', () => {
        const berry = (resolution) => list({ 'yarn.lock': `__metadata:\n  version: 8\n\n"x@npm:1.0.0":\n  version: 1.0.0\n  resolution: "${resolution}"\n` });
        assert.deepEqual(berry('@s/x@workspace:packages/x'), []);
        assert.deepEqual(berry('x@https://github.com/a/x.git#@workspace:x'), ['x@1.0.0']);
    });
});

test('YAML warnings don\'t quote the lock file', async () => {
    const seen = [];
    const onWarning = (w) => seen.push(String(w));
    process.on('warning', onWarning);
    try {
        list({ 'pubspec.lock': 'packages:\n  a: !SECRET\n    source: hosted\n    version: "1.0.0"\n  ? {k: SECRET}\n  : {source: sdk}\n' });
        list({ 'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: !SECRET {}\n  ? {k: SECRET}\n  : {}\n" });
        list({ 'yarn.lock': '__metadata:\n  version: 8\n"a@npm:1.0.0": !SECRET\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n? {k: SECRET}\n: {}\n' });
        await new Promise(setImmediate);
    } finally {
        process.off('warning', onWarning);
    }
    assert.deepEqual(seen, []);
});

test('the SPDX document describes optional packages too', () => {
    const { generateSPDX } = require('../src/generators/spdx');
    const comps = parse({ 'pom.xml': '<project><profiles><profile><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1</version></dependency></dependencies></profile></profiles></project>' });
    assert.equal(comps[0].scope, 'optional');
    const spdx = generateSPDX(comps, { name: 'x', version: '1' });
    assert.equal(spdx.relationships.filter((r) => r.relationshipType === 'DESCRIBES').length, 1);
});

test('the CycloneDX file says whether packages are missing', async () => {
    const { generateFromDirectory } = require('../src/pipeline');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-gaps-'));
    const { warn } = console;
    console.warn = () => {};
    const aggregate = async (files) => {
        for (const name of fs.readdirSync(dir)) fs.rmSync(path.join(dir, name));
        for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
        const { cyclonedx } = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false });
        assert.equal(cyclonedx.compositions.length, 1);
        assert.equal(cyclonedx.compositions[0].assemblies.length, cyclonedx.components.length);
        return cyclonedx.compositions[0].aggregate;
    };
    const lock = (pkg) => ({ 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' }, 'node_modules/b': pkg } }) });
    try {
        assert.equal(await aggregate(lock({ version: '2.0.0' })), 'complete');
        assert.equal(await aggregate(lock({})), 'incomplete', 'a package without a version');
        assert.equal(await aggregate({ ...lock({ version: '2.0.0' }), 'composer.lock': '<<<<<<< HEAD' }), 'incomplete', 'a skipped file');
        assert.equal(await aggregate({ 'requirements.txt': 'flask==3.0.0\n' }), 'incomplete', 'only direct dependencies');
        assert.equal(await aggregate({ 'go.mod': 'module m\ngo 1.22\nrequire a.b/c v1.0.0\n' }), 'complete');
        assert.equal(await aggregate({ 'go.mod': 'module m\ngo 1.22\nrequire a.b/c v1.0.0\n<<<<<<< HEAD\n' }), 'incomplete', 'an unread part');
    } finally {
        console.warn = warn;
        fs.rmSync(dir, { recursive: true });
    }
});

test('a scan with an unread part is not complete', async () => {
    const { generateFromDirectory } = require('../src/pipeline');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-gaps-'));
    const { warn } = console;
    const realFetch = globalThis.fetch;
    console.warn = () => {};
    globalThis.fetch = async (url, { body } = {}) => ({ ok: true, json: async () => ({ results: JSON.parse(body).queries.map(() => ({})) }) });
    try {
        const scan = async (text) => {
            fs.writeFileSync(path.join(dir, 'requirements.txt'), text);
            return (await generateFromDirectory(dir, { licenses: false, docker: false, aibom: false })).stats;
        };
        const { totalComponents, vulnDataIncomplete } = await scan('flask==3.0.0\n');
        assert.deepEqual([totalComponents, vulnDataIncomplete], [1, false]);
        assert.equal((await scan('flask==3.0.0\n-r other.txt\n')).vulnDataIncomplete, true);
        assert.equal((await scan('flask\n')).vulnDataIncomplete, true);

        fs.rmSync(path.join(dir, 'requirements.txt'));
        for (const [location, expected] of [['https://github.com/a/x', false], ['', true]]) {
            fs.writeFileSync(path.join(dir, 'Package.resolved'), JSON.stringify({ pins: [{ identity: 'a.x', location, state: { version: '1.0.0' } }], version: 2 }));
            const { stats } = await generateFromDirectory(dir, { licenses: false, docker: false, aibom: false });
            assert.equal(stats.vulnDataIncomplete, expected, 'OSV lists Swift packages by address');
        }
    } finally {
        console.warn = warn;
        globalThis.fetch = realFetch;
        fs.rmSync(dir, { recursive: true });
    }
});
