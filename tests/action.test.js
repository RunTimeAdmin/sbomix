'use strict';

// action.yml: the steps after the scan run for real, with bash and jq, and a
// stand-in for curl that keeps what it was given. GitHub's runners have jq;
// without it the tests that need it are skipped.

const { test } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const YAML = require('yaml');

const source = fs.readFileSync(path.join(__dirname, '../action.yml'), 'utf8');
const step   = (name) => YAML.parse(source).runs.steps.find((s) => s.name === name);
const needsJq = { skip: spawnSync('bash', ['-c', 'jq --version']).status !== 0 && 'jq not installed' };

// The flags GitHub uses for `shell: bash`.
const runStep = (name, env) => spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', step(name).run],
    { encoding: 'utf8', env: { ...process.env, ...env } });

function tempDir(fn) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-action-'));
    try { return fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

test('no fixed path in /tmp, which other jobs on the same machine share', () => {
    assert.doesNotMatch(source, /\/tmp\b/);
});

// files: what is in the output folder. Returns the step's exit code, log and upload.
function upload(format, files) {
    return tempDir((dir) => {
        const out = path.join(dir, 'sbom');
        const bin = path.join(dir, 'bin');
        fs.mkdirSync(out);
        fs.mkdirSync(bin);
        for (const f of files) fs.writeFileSync(path.join(out, f), JSON.stringify({ file: f }));
        fs.writeFileSync(path.join(dir, 'sbomix-summary.json'), '{"critical":0}');
        fs.writeFileSync(path.join(bin, 'curl'), `#!/bin/bash
cat > "$RUNNER_TEMP/sent.json"
echo '{"sbomId":"1"}' > "$RUNNER_TEMP/sbomix-response.json"
echo 'SBOMix-Key-Expires: never' > "$RUNNER_TEMP/sbomix-headers.txt"
printf 201
`, { mode: 0o755 });
        const r = runStep('Push to SBOMix API', {
            PATH: `${bin}${path.delimiter}${process.env.PATH}`,
            RUNNER_TEMP: dir, SCAN_OUT: out, SCAN_FORMAT: format, GITHUB_REPOSITORY: 'o/r', GITHUB_SHA: 'abc', REF_NAME: 'main',
            SBOMIX_API_URL: 'https://api.example.test', SBOMIX_API_KEY: 'k',
        });
        const sent = path.join(dir, 'sent.json');
        return { status: r.status, log: r.stdout + r.stderr, sent: fs.existsSync(sent) ? JSON.parse(fs.readFileSync(sent, 'utf8')) : null };
    });
}

for (const [format, files, old = []] of [
    ['both',      ['bom.cyclonedx.json', 'bom.spdx.json']],
    ['both',      ['bom.cyclonedx.json', 'bom.spdx.json', 'aibom.json']],
    ['cyclonedx', ['bom.cyclonedx.json']],
    ['cyclonedx', ['bom.cyclonedx.json', 'aibom.json']],
    ['cyclonedx', ['bom.cyclonedx.json'], ['bom.spdx.json']],
]) {
    test(`upload with format ${format}: ${files.join(', ')}${old.length ? `, and an old ${old}` : ''}`, needsJq, () => {
        const { status, log, sent } = upload(format, [...files, ...old]);
        assert.strictEqual(status, 0, log);
        const has = (f) => (files.includes(f) ? { file: f } : undefined);
        assert.deepStrictEqual(sent, JSON.parse(JSON.stringify({
            app: 'o/r', version: 'main', commit: 'abc', branch: 'main', cyclonedx: has('bom.cyclonedx.json'),
            stats: { critical: 0 }, spdx: has('bom.spdx.json'), aibom: has('aibom.json'), _source: 'github-action',
        })));
    });
}

test('upload with format spdx: says what to change, sends nothing, also with an old CycloneDX file', () => {
    for (const files of [['bom.spdx.json'], ['bom.spdx.json', 'bom.cyclonedx.json']]) {
        const { status, log, sent } = upload('spdx', files);
        assert.strictEqual(status, 1);
        assert.match(log, /::error title=SBOMix upload failed::The API needs the CycloneDX file/);
        assert.strictEqual(sent, null);
    }
});

test('the upload step gets the format setting', () => {
    assert.strictEqual(step('Push to SBOMix API').env.SCAN_FORMAT, '${{ inputs.format }}');
});

test('every step reads the summary where the scan step writes it', () => {
    assert.match(step('Generate SBOM').run, /--json > "\$RUNNER_TEMP\/sbomix-summary\.json"/);
});

test('fail-on-critical and fail-on-incomplete stop the job, and only when asked', needsJq, () => tempDir((dir) => {
    const gate = (summary, critical, incomplete) => {
        fs.writeFileSync(path.join(dir, 'sbomix-summary.json'), JSON.stringify(summary));
        return runStep('Fail on critical', { RUNNER_TEMP: dir, FAIL_ON_CRITICAL: critical, FAIL_ON_INCOMPLETE: incomplete }).status;
    };
    assert.strictEqual(gate({ critical: 2 }, 'true', 'false'), 1);
    assert.strictEqual(gate({ critical: 0 }, 'true', 'false'), 0);
    assert.strictEqual(gate({ critical: 2 }, 'false', 'true'), 0);
    assert.strictEqual(gate({ critical: 0, vulnDataIncomplete: true }, 'false', 'true'), 1);
    assert.strictEqual(gate({ critical: 0, vulnDataIncomplete: true }, 'true', 'false'), 0);
}));

test('the PR comment shows the numbers of this scan', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-action-'));
    const saved = { ...process.env };
    const posted = [];
    try {
        fs.writeFileSync(path.join(dir, 'sbomix-summary.json'),
            JSON.stringify({ totalComponents: 41, critical: 3, vulnerabilities: 7, ecosystems: ['npm'], elapsedMs: 5 }));
        Object.assign(process.env, { RUNNER_TEMP: dir, SCAN_OUT: dir, GITHUB_SHA: 'abcdef0123' });
        const AsyncFunction = (async () => {}).constructor;
        await new AsyncFunction('require', 'github', 'context', step('PR comment').with.script)(
            require,
            { rest: { issues: { createComment: async (c) => { posted.push(c); } } } },
            { repo: { owner: 'o', repo: 'r' }, issue: { number: 5 } });
    } finally {
        for (const k of ['RUNNER_TEMP', 'SCAN_OUT', 'GITHUB_SHA']) {
            if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k];
        }
        fs.rmSync(dir, { recursive: true, force: true });
    }
    assert.strictEqual(posted.length, 1);
    assert.match(posted[0].body, /Components \| \*\*41\*\*/);
    assert.match(posted[0].body, /3 critical vulnerabilities found/);
});
