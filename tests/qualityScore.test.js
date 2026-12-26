'use strict';

// The last 25 points of the quality score are for lock files. requirements.txt and pom.xml aren't
// lock files. For pom.xml with --resolve-maven, see mavenExec.test.js.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { generateFromDirectory } = require('../src/pipeline');

async function score(files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-score-'));
    try {
        for (const [file, content] of Object.entries(files)) {
            fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
            fs.writeFileSync(path.join(dir, file), content);
        }
        return (await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false })).stats.qualityScore;
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

const REQUIREMENTS = 'django==4.2.0\n';
const POM = '<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>';
const POETRY = '[[package]]\nname = "django"\nversion = "4.2.0"\n';

// Without hashes and licenses, 25 points for the purl are left, and up to 25 for the files.
test('requirements.txt and pom.xml get no points for a lock file', async () => {
    assert.equal(await score({ 'poetry.lock': POETRY }), 50);
    assert.equal(await score({ 'requirements.txt': REQUIREMENTS }), 25);
    assert.equal(await score({ 'pom.xml': POM }), 25);
});

test("the project's own packages don't lower the score", async () => {
    const lock = (own) => JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...own, 'node_modules/a': { version: '1.0.0', license: 'MIT', integrity: `sha512-${Buffer.alloc(64, 1).toString('base64')}` } } });
    assert.equal(await score({ 'package-lock.json': lock({}) }), 100);
    assert.equal(await score({ 'package-lock.json': lock({ 'packages/x': {}, 'packages/y': { version: '1.0.0' } }) }), 100);
    assert.equal(await score({ 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'packages/y': { version: '1.0.0' } } }) }), 50);
});

test('a project gets points for the share of its files that are lock files', async () => {
    assert.equal(await score({ 'a/poetry.lock': POETRY, 'b/requirements.txt': REQUIREMENTS }), 38);
    assert.equal(await score({ 'a/poetry.lock': POETRY, 'b/poetry.lock': POETRY, 'c/pom.xml': POM, 'd/pom.xml': POM }), 38);
    assert.equal(await score({ 'poetry.lock': POETRY, 'requirements.txt': REQUIREMENTS }), 50);   // only the lock file is read
});
