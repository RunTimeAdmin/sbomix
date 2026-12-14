'use strict';

// Resource limits for scanning untrusted repos: the lock file size cap and the
// hosted worker's parse deadline.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');

const { parseLockFile, MAX_LOCKFILE_BYTES } = require('../src/parsers/index');
const { runPipelineInThread } = require('../src/api/workers/pipelineThread');
const { generateFromDirectory } = require('../src/pipeline');

let dir;

before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-limits-'));
    fs.writeFileSync(path.join(dir, 'requirements.txt'), 'requests==2.31.0\n');
});

after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('lock file over the size cap is refused before it is read', () => {
    const big = path.join(dir, 'big', 'Cargo.lock');
    fs.mkdirSync(path.dirname(big));
    fs.closeSync(fs.openSync(big, 'w'));
    fs.truncateSync(big, MAX_LOCKFILE_BYTES + 1);   // sparse: no real disk use
    assert.throws(() => parseLockFile({ type: 'cargo-lock', path: big }), /lock file cap/);
});

test('pipeline thread returns the SBOM within its budget', async () => {
    const r = await runPipelineInThread(dir, { vulns: false, licenses: false }, 30_000);
    assert.strictEqual(r.cyclonedx.bomFormat, 'CycloneDX');
    assert.ok(r.stats.totalComponents >= 1);
});

test('pipeline thread is killed when the budget runs out', async () => {
    await assert.rejects(runPipelineInThread(dir, { vulns: false, licenses: false }, 1), /timed out/);
    await assert.rejects(runPipelineInThread(dir, { vulns: false, licenses: false }, 0), /timed out/);
});

test('Docker base-image lookups are capped per scan', async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-docker-'));
    fs.writeFileSync(path.join(repo, 'requirements.txt'), 'requests==2.31.0\n');
    for (let i = 0; i < 30; i++) {
        fs.mkdirSync(path.join(repo, `svc${i}`));
        fs.writeFileSync(path.join(repo, `svc${i}`, 'Dockerfile'), `FROM example/img${i}:1\n`);
    }
    const realFetch = global.fetch;
    let authCalls = 0;
    global.fetch = async (url) => {
        if (String(url).startsWith('https://auth.docker.io/')) authCalls++;
        return { ok: false, status: 503, json: async () => ({}) };
    };
    try {
        await generateFromDirectory(repo, { vulns: false, licenses: false });
    } finally {
        global.fetch = realFetch;
        fs.rmSync(repo, { recursive: true, force: true });
    }
    assert.strictEqual(authCalls, 20);
});

test('pipeline thread out of memory fails the job, not the process', async () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-oom-'));
    // 15 MB of tiny entries: under the size cap, far over an 8 MB heap once parsed.
    const pkgs = { '': {} };
    for (let i = 0; i < 150_000; i++) pkgs[`node_modules/p${i}`] = { version: '1.0.0' };
    fs.writeFileSync(path.join(repo, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: pkgs }));
    try {
        await assert.rejects(
            runPipelineInThread(repo, { vulns: false, licenses: false, docker: false }, 60_000, 8),
            /out of memory/);
    } finally {
        fs.rmSync(repo, { recursive: true, force: true });
    }
});
