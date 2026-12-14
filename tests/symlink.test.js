'use strict';

// Regression test for symlink-following in the scanners. A repo under scan must
// not be able to make sbomix read a file outside it through a symlink, and the
// AI-BOM must not copy prompt-file text unless the caller asks for it.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');

const { generateFromDirectory } = require('../src/pipeline');
const { scanEnvForSigningKeyNames } = require('../src/signingSurface');

const CANARY = 'CANARY_9f3b';
let root, outside, canSymlink = true;

function link(target, at, type) {
    fs.symlinkSync(target, at, type);
}

before(() => {
    outside = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-outside-'));
    root    = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-symlink-'));

    // Host files the scanner must never read.
    const secret = path.join(outside, 'secret.txt');
    fs.writeFileSync(secret, `${CANARY}\nOPENAI_MODEL=${CANARY}-model\nPRIVATE_KEY=${CANARY}\n`);
    fs.writeFileSync(path.join(outside, 'package-lock.json'), JSON.stringify({
        name: 'x', lockfileVersion: 3,
        packages: { '': {}, [`node_modules/${CANARY.toLowerCase()}-pkg`]: { version: '1.0.0' } },
    }));
    fs.writeFileSync(path.join(outside, 'Dockerfile'), `FROM ${CANARY.toLowerCase()}-image:1\n`);
    const outDir = path.join(outside, 'dir');
    fs.mkdirSync(outDir);
    fs.writeFileSync(path.join(outDir, 'CLAUDE.md'), CANARY);
    fs.writeFileSync(path.join(outDir, 'requirements.txt'), `${CANARY.toLowerCase()}-req==1.0.0\n`);
    fs.writeFileSync(path.join(outDir, 'mcp.json'), JSON.stringify({ mcpServers: { [CANARY]: { command: 'node' } } }));

    // The repo under scan: one real lock file and one real prompt file.
    fs.writeFileSync(path.join(root, 'requirements.txt'), 'requests==2.31.0\n');
    fs.writeFileSync(path.join(root, 'AGENTS.md'), 'real agent instructions');

    try {
        link(secret, path.join(root, 'CLAUDE.md'), 'file');
        link(secret, path.join(root, '.env'), 'file');
        link(path.join(outside, 'package-lock.json'), path.join(root, 'package-lock.json'), 'file');
        link(path.join(outside, 'Dockerfile'), path.join(root, 'Dockerfile'), 'file');
        fs.mkdirSync(path.join(root, '.github'));
        link(secret, path.join(root, '.github', 'copilot-instructions.md'), 'file');
        // Directory links: 'junction' on Windows needs no admin rights; ignored elsewhere.
        link(outDir, path.join(root, 'linked'), 'junction');
        link(outDir, path.join(root, '.cursor'), 'junction');
    } catch (err) {
        if (err.code === 'EPERM') canSymlink = false;
        else throw err;
    }
});

after(() => {
    fs.rmSync(root,    { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
});

test('scan does not follow symlinks out of the repo', async (t) => {
    if (!canSymlink) return t.skip('symlinks not permitted on this host');
    const result = await generateFromDirectory(root, { vulns: false, licenses: false });
    const all = JSON.stringify({
        cyclonedx: result.cyclonedx, spdx: result.spdx, aiBom: result.aiBom,
        components: result.components, stats: result.stats,
    });
    assert.ok(!all.toLowerCase().includes(CANARY.toLowerCase()),
        'canary content from outside the repo reached the scan output');
    assert.deepStrictEqual(result.stats.lockFilesScanned, [path.join(root, 'requirements.txt')]);
});

test('signing-key scan skips a symlinked .env', (t) => {
    if (!canSymlink) return t.skip('symlinks not permitted on this host');
    assert.deepStrictEqual(scanEnvForSigningKeyNames(root), []);
});

test('prompt snippets are off by default and opt-in', async (t) => {
    if (!canSymlink) return t.skip('symlinks not permitted on this host');
    const prompt = (r) => r.aiBom.components.find((c) => c.name === 'prompt:AGENTS.md');

    const off = await generateFromDirectory(root, { vulns: false, licenses: false });
    assert.ok(prompt(off), 'AGENTS.md should still be inventoried');
    assert.strictEqual(prompt(off).aiMetadata.snippet, undefined);

    const on = await generateFromDirectory(root, { vulns: false, licenses: false, promptSnippets: true });
    assert.strictEqual(prompt(on).aiMetadata.snippet, 'real agent instructions');
});
