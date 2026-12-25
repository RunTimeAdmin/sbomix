'use strict';

// Scanning a Maven project must not run `mvn` unless the caller opts in.
// Maven executes code from the project it runs in (.mvn/jvm.config,
// extensions, plugins), and the project may be an untrusted clone.

const { test, describe, before, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('fs');
const os   = require('os');
const path = require('path');

const { parsePomXml }           = require('../src/parsers/maven');
const { parseLockFile }         = require('../src/parsers/index');
const { generateFromDirectory } = require('../src/pipeline');

const POM = `<?xml version="1.0"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.9</version>
    </dependency>
  </dependencies>
</project>
`;

// Stands in for mvn: notes its arguments, then does what the test wrote to answer.json.
const FAKE_MVN = `
const fs = require('fs'), path = require('path');
fs.writeFileSync(path.join(__dirname, 'ran.json'), JSON.stringify({ args: process.argv.slice(2), cwd: process.cwd() }));
const { tree, exit } = JSON.parse(fs.readFileSync(path.join(__dirname, 'answer.json'), 'utf8'));
const out = process.argv.find((arg) => arg.startsWith('-DoutputFile='));
if (tree !== undefined) fs.writeFileSync(out.slice('-DoutputFile='.length), tree);
console.log('text of its own');
process.exit(exit || 0);
`;

const dep = (id, version, rest = '') => `<dependency><groupId>g</groupId><artifactId>${id}</artifactId>${version ? `<version>${version}</version>` : ''}${rest}</dependency>`;

describe('maven: --resolve-maven', () => {
    const { write } = process.stderr;
    const vars = ['PATH', 'TEMP', 'TMP', 'TMPDIR'];
    const old  = Object.fromEntries(vars.map((name) => [name, process.env[name]]));
    let tmp, bin, projDir, pom, messages;

    before(() => {
        // Maven's output goes to the temp folder, whose name can have any character.
        tmp     = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-mvn & (test) '));
        projDir = path.join(tmp, 'proj');
        pom     = path.join(projDir, 'pom.xml');
        bin     = path.join(tmp, 'bin');
        for (const dir of [bin, projDir, path.join(tmp, 'temp')]) fs.mkdirSync(dir);
        fs.writeFileSync(path.join(bin, 'fake.js'), FAKE_MVN);
        fs.writeFileSync(path.join(bin, 'mvn'), `#!/bin/sh\nexec "${process.execPath}" "$(dirname "$0")/fake.js" "$@"\n`, { mode: 0o755 });
        fs.writeFileSync(path.join(bin, 'mvn.cmd'), `@"${process.execPath}" "%~dp0fake.js" %*\r\n`);
        process.env.PATH = `${process.platform === 'win32' ? `"${bin}"` : bin}${path.delimiter}${old.PATH}`;   // quotes are allowed on Windows
        process.env.TEMP = process.env.TMP = process.env.TMPDIR = path.join(tmp, 'temp');
        process.stderr.write = (text) => { messages += text; return true; };
    });

    beforeEach(() => {
        messages = '';
        fs.writeFileSync(pom, POM);
        fs.rmSync(path.join(bin, 'ran.json'), { force: true });
        answer({ exit: 1 });
    });

    after(() => {
        process.stderr.write = write;
        for (const name of vars) {
            if (old[name] === undefined) delete process.env[name];
            else process.env[name] = old[name];
        }
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const answer = (what) => fs.writeFileSync(path.join(bin, 'answer.json'), JSON.stringify(what));
    const mvnRan = () => fs.existsSync(path.join(bin, 'ran.json'));
    const treeOf = (...all) => ['com.example:demo:jar:1.0.0', ...all.map((l) => (/^\w/.test(l) ? `+- ${l}` : l))].join('\n') + '\n';
    const writePom = (body) => fs.writeFileSync(pom, `<project>${body}</project>`);
    const listed = (opts = { resolveMaven: true }) => parsePomXml(pom, opts).map((c) => `${c.name}@${c.version} ${c.scope}`);
    const NO_NETWORK = { vulns: false, licenses: false, docker: false, aibom: false };

    test('mvn does not run unless asked for', async () => {
        assert.ok(parsePomXml(pom).some((c) => c.name === 'org.slf4j/slf4j-api'), 'declared dep missing');
        parseLockFile({ type: 'maven-pom', path: pom });
        await generateFromDirectory(projDir, NO_NETWORK);
        assert.equal(mvnRan(), false);
    });

    test('mvn runs in the project, for this pom.xml only, and leaves nothing behind', async () => {
        answer({ tree: treeOf() });
        await generateFromDirectory(projDir, { ...NO_NETWORK, resolveMaven: true });
        const { args, cwd } = JSON.parse(fs.readFileSync(path.join(bin, 'ran.json'), 'utf8'));
        assert.equal(fs.realpathSync(cwd), fs.realpathSync(projDir));
        assert.ok(args.includes('-N'), args.join(' '));
        // The first one fails if a package is missing, the second one doesn't.
        assert.ok(args.indexOf('dependency:list') > 0 && args.indexOf('dependency:tree') > args.indexOf('dependency:list'), args.join(' '));
        assert.deepEqual(fs.readdirSync(path.join(tmp, 'temp')), []);
        assert.equal(messages.includes('text of its own'), false);
    });

    test('pom.xml counts as a lock file in the quality score only with a whole tree', async () => {
        const score = async (opts) => (await generateFromDirectory(projDir, { ...NO_NETWORK, ...opts })).stats.qualityScore;
        const tree = treeOf('org.slf4j:slf4j-api:jar:2.0.9:compile');
        assert.equal(await score({}), 25);
        answer({ tree });
        assert.equal(await score({ resolveMaven: true }), 50);
        answer({ tree, exit: 1 });
        assert.equal(await score({ resolveMaven: true }), 25);
        answer({ tree: `${tree}something else\n` });
        assert.equal(await score({ resolveMaven: true }), 25);
    });

    test('every kind of line in a tree', () => {
        writePom('<artifactId>x</artifactId>');
        answer({ tree: treeOf(
            '+- org.apache.logging.log4j:log4j-core:jar:2.14.1:compile',
            '|  \\- org.apache.logging.log4j:log4j-api:jar:2.14.1:compile',
            '+- io.netty:netty-transport-native-epoll:jar:linux-x86_64:4.1.100.Final:compile',
            '|  +- g:opt:jar:1.10:runtime (optional)',
            '|  |  \\- g:managed:jar:3:compile (version managed from 2; scope managed from test)',
            '+- junit:junit:jar:4.13.2:test',
            '\\- javax.servlet:javax.servlet-api:jar:4.0.1:provided',
        ).replaceAll('\n', os.EOL) });
        assert.deepEqual(listed(), [
            'org.apache.logging.log4j/log4j-core@2.14.1 required',
            'org.apache.logging.log4j/log4j-api@2.14.1 required',
            'io.netty/netty-transport-native-epoll@4.1.100.Final required',
            'g/opt@1.10 required',
            'g/managed@3 required',
            'junit/junit@4.13.2 dev',
            'javax.servlet/javax.servlet-api@4.0.1 dev',
        ]);
        for (const other of ['something else', '|  \\- (g:a:jar:0.9:compile - omitted for conflict with 1.0)', '\u251c\u2500 g:b']) {
            answer({ tree: treeOf('g:a:jar:1.0:compile', other) });
            assert.deepEqual(listed(), ['g/a@1.0 required', 'unknown@unknown required'], other);
        }
        answer({ tree: treeOf('g:a:test-jar:tests:1.0:test', 'g:a:jar:1.0:compile', 'g:a:jar:x:1.0:provided') });
        assert.deepEqual(listed(), ['g/a@1.0 required'], 'the strongest scope');
    });

    test('Maven fills in versions and knows which profiles are on', () => {
        const onByDefault = '<activation><activeByDefault>true</activeByDefault></activation>';
        writePom(`<dependencies>${dep('a')}${dep('b')}${dep('c', '1')}</dependencies>`);
        assert.deepEqual(listed({}), ['g/a@unknown required', 'g/b@unknown required', 'g/c@1 required']);
        answer({ tree: treeOf('g:a:jar:1.10:compile', 'g:c:jar:1:compile') });
        assert.deepEqual(listed(), ['g/b@unknown required', 'g/c@1 required', 'g/a@1.10 required']);

        writePom(`<profiles><profile><dependencies>${dep('a', '1')}${dep('c', '1')}</dependencies></profile></profiles>`);
        answer({ tree: treeOf('g:a:jar:1:compile') });
        assert.deepEqual(listed(), ['g/a@1 required', 'g/c@1 optional']);

        // Without its default profile, this one has a version from the parent POM.
        writePom(`<dependencies>${dep('a', '${x}')}</dependencies><profiles><profile>${onByDefault}<properties><x>2</x></properties></profile></profiles>`);
        answer({ tree: treeOf('g:a:jar:2:compile') });
        assert.deepEqual(listed(), ['g/a@2 required', 'g/a@unknown optional']);
        answer({ tree: treeOf('g:a:jar:1:compile') });
        assert.deepEqual(listed(), ['g/a@2 required', 'g/a@1 required']);
    });

    test('a tree written below the list (appendOutput)', () => {
        writePom('<artifactId>x</artifactId>');
        answer({ tree: `\nThe following files have been resolved:\n   g:a:jar:1:compile\n\n${treeOf('g:a:jar:1:compile', 'g:b:jar:2:compile')}`.replaceAll('\n', os.EOL) });
        assert.deepEqual(listed(), ['g/a@1 required', 'g/b@2 required']);
    });

    test('without a tree from Maven, the scan is not complete', async () => {
        const scan = async () => (await generateFromDirectory(projDir, { ...NO_NETWORK, resolveMaven: true })).cyclonedx;
        const names = (cdx) => cdx.components.map((c) => c.name).sort();
        const oldPath = process.env.PATH;
        for (const [what, message] of [
            [() => answer({ exit: 1 }), /mvn failed\. .*mvn install/],
            [() => answer({ exit: 1, tree: treeOf('g:half:jar:1:compile') }), /mvn failed/],
            [() => answer({}), /mvn gave no dependency tree/],
            [() => answer({ tree: '\nThe following files have been resolved:\n   g:half:jar:1:compile\n' }), /mvn gave no dependency tree/],
            [() => answer({ tree: '1537227906 com.example:demo:jar:1.0.0\n#\n' }), /mvn gave no dependency tree/],
            [() => { process.env.PATH = projDir; }, /mvn was not found/],
        ]) {
            messages = '';
            what();
            const cdx = await scan();
            assert.match(messages, message);
            assert.deepEqual(names(cdx), ['org.slf4j/slf4j-api', 'unknown'], String(message));
            assert.equal(cdx.compositions[0].aggregate, 'incomplete');
        }
        process.env.PATH = oldPath;
    });

    test('settings of the project that shorten the tree', () => {
        const plugin = (body, id = 'maven-dependency-plugin') => `<plugins><plugin><artifactId>${id}</artifactId>${body}</plugin></plugins>`;
        const config = (name) => `<configuration><${name}>x</${name}></configuration>`;
        const isFlagged = (body) => { writePom(`<artifactId>x</artifactId>${body}`); return listed().includes('unknown@unknown required'); };
        answer({ tree: treeOf('g:a:jar:1:compile') });
        for (const body of [
            '<properties><scope>runtime</scope></properties>',
            `<build>${plugin(config('scope'))}</build>`,
            `<build><pluginManagement>${plugin(config('includes'))}</pluginManagement></build>`,
            `<build>${plugin(`<executions><execution><id>default-cli</id>${config('excludes')}</execution></executions>`)}</build>`,
            `<profiles><profile><build>${plugin(config('excludes'))}</build></profile></profiles>`,
        ]) assert.equal(isFlagged(body), true, body);
        for (const body of [
            '<properties/>',
            '<properties><!-- none --></properties>',
            '<profiles><profile><properties></properties></profile></profiles>',
            `<build>${plugin('<configuration/>')}</build>`,
            '<properties><excludeTransitive>true</excludeTransitive></properties>',
            `<build>${plugin(config('includeScope'))}</build>`,
            `<build>${plugin(config('excludes'), 'maven-jar-plugin')}</build>`,
            `<build>${plugin(`<executions><execution><id>unpack</id>${config('excludes')}</execution></executions>`)}</build>`,
        ]) assert.equal(isFlagged(body), false, body);
    });

    test('a mvn in the project itself does not run', { skip: process.platform !== 'win32' && 'a shell on Windows looks there first' }, () => {
        const planted = path.join(projDir, 'mvn.cmd');
        fs.writeFileSync(planted, '@echo x> "%~dp0planted.txt"\r\n');
        answer({ tree: treeOf('g:a:jar:1:compile') });
        assert.ok(listed().includes('g/a@1 required'));
        assert.equal(fs.existsSync(path.join(projDir, 'planted.txt')), false);
        fs.rmSync(planted);
    });
});
