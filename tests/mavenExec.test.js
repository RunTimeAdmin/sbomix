'use strict';

// Scanning a Maven project must not run `mvn` unless the caller opts in.
// Maven executes code from the project it runs in (.mvn/jvm.config,
// extensions, plugins), and the project may be an untrusted clone.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('fs');
const os   = require('os');
const path = require('path');

const { parsePomXml }           = require('../src/parsers/maven');
const { parseLockFile }         = require('../src/parsers/index');
const { generateFromDirectory } = require('../src/pipeline');

// Node refuses to spawn a .cmd shim without a shell on Windows, so a stand-in
// mvn is only reachable on POSIX. CI runs this on Linux.
const POSIX = process.platform !== 'win32';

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

describe('maven: mvn runs only on request', { skip: !POSIX && 'needs a POSIX shell to stand in for mvn' }, () => {
    let tmp, projDir, pom, marker, oldPath;

    before(() => {
        tmp     = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-mvn-'));
        projDir = path.join(tmp, 'proj');
        pom     = path.join(projDir, 'pom.xml');
        marker  = path.join(tmp, 'mvn-ran');
        const binDir = path.join(tmp, 'bin');
        fs.mkdirSync(binDir);
        fs.mkdirSync(projDir);
        fs.writeFileSync(pom, POM);
        // Stand-in mvn: records that it ran, then fails so the parser falls back.
        fs.writeFileSync(path.join(binDir, 'mvn'), `#!/bin/sh\ntouch "${marker}"\nexit 1\n`, { mode: 0o755 });
        oldPath = process.env.PATH;
        process.env.PATH = `${binDir}${path.delimiter}${oldPath}`;
    });

    after(() => {
        process.env.PATH = oldPath;
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const mvnRan = () => fs.existsSync(marker);
    const reset  = () => fs.rmSync(marker, { force: true });

    test('parsePomXml with no options does not run mvn', () => {
        reset();
        const comps = parsePomXml(pom);
        assert.equal(mvnRan(), false);
        assert.ok(comps.some((c) => c.name === 'org.slf4j/slf4j-api'), 'declared dep missing');
    });

    test('parseLockFile on a pom does not run mvn', () => {
        reset();
        parseLockFile({ type: 'maven-pom', path: pom });
        assert.equal(mvnRan(), false);
    });

    test('a full scan of a Maven project does not run mvn', async () => {
        reset();
        await generateFromDirectory(projDir, { vulns: false, licenses: false, docker: false, aibom: false });
        assert.equal(mvnRan(), false);
    });

    test('resolveMaven: true still runs mvn (the opt-in works)', () => {
        reset();
        parsePomXml(pom, { resolveMaven: true });
        assert.equal(mvnRan(), true);
    });

    test('a version that only Maven knows replaces the unknown one', () => {
        const mvn = path.join(tmp, 'bin', 'mvn'), script = fs.readFileSync(mvn), other = path.join(tmp, 'other.xml');
        fs.writeFileSync(other, POM.replace('</dependencies>', ['a', 'b'].map((id) => `<dependency><groupId>g</groupId><artifactId>${id}</artifactId></dependency>`).join('') + '</dependencies>'));
        const list = (opts) => parsePomXml(other, opts).map((c) => `${c.name}@${c.version}`);
        try {
            fs.writeFileSync(mvn, '#!/bin/sh\necho "[INFO]    org.slf4j:slf4j-api:jar:2.0.9:compile"\necho "[INFO]    g:a:jar:1.10:compile"\n');
            assert.deepEqual(list(), ['org.slf4j/slf4j-api@2.0.9', 'g/a@unknown', 'g/b@unknown']);
            assert.deepEqual(list({ resolveMaven: true }), ['org.slf4j/slf4j-api@2.0.9', 'g/b@unknown', 'g/a@1.10']);

            const inProfile = (id) => `<dependency><groupId>g</groupId><artifactId>${id}</artifactId><version>1.10</version></dependency>`;
            fs.writeFileSync(other, POM.replace('</project>', `<profiles><profile><dependencies>${inProfile('a')}${inProfile('c')}</dependencies></profile></profiles></project>`));
            const scopes = parsePomXml(other, { resolveMaven: true }).map((c) => `${c.name} ${c.scope}`);
            assert.deepEqual(scopes, ['org.slf4j/slf4j-api required', 'g/a required', 'g/c optional'], 'Maven lists what is on');
        } finally {
            fs.writeFileSync(mvn, script);
        }
    });

    test('resolveMaven reaches the parser through a full scan', async () => {
        reset();
        await generateFromDirectory(projDir, { vulns: false, licenses: false, docker: false, aibom: false, resolveMaven: true });
        assert.equal(mvnRan(), true);
    });
});
