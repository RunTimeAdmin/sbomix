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
