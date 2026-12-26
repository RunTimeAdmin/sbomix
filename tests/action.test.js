'use strict';

// action.yml: the upload step runs for real, with bash and jq, and a stand-in for
// curl that keeps what it was given. GitHub's runners have jq; without it the
// upload tests are skipped.

const { test } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const YAML = require('yaml');

const source = fs.readFileSync(path.join(__dirname, '../action.yml'), 'utf8');
const push   = YAML.parse(source).runs.steps.find((s) => s.name === 'Push to SBOMix API').run;
const hasJq  = spawnSync('bash', ['-c', 'jq --version']).status === 0;

test('no fixed path in /tmp, which other jobs on the same machine share', () => {
    assert.doesNotMatch(source, /\/tmp\b/);
});

// files: what the scan wrote. Returns the step's exit code, log and upload.
function upload(files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-action-'));
    try {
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
        // The flags GitHub uses for \`shell: bash\`.
        const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', push], {
            encoding: 'utf8',
            env: {
                ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}`,
                RUNNER_TEMP: dir, SCAN_OUT: out, GITHUB_REPOSITORY: 'o/r', GITHUB_SHA: 'abc', REF_NAME: 'main',
                SBOMIX_API_URL: 'https://api.example.test', SBOMIX_API_KEY: 'k',
            },
        });
        const sent = path.join(dir, 'sent.json');
        return { status: r.status, log: r.stdout + r.stderr, sent: fs.existsSync(sent) ? JSON.parse(fs.readFileSync(sent, 'utf8')) : null };
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

for (const [format, files] of [
    ['both',                    ['bom.cyclonedx.json', 'bom.spdx.json']],
    ['both, with an AI-BOM',    ['bom.cyclonedx.json', 'bom.spdx.json', 'aibom.json']],
    ['cyclonedx',               ['bom.cyclonedx.json']],
    ['cyclonedx, with an AI-BOM', ['bom.cyclonedx.json', 'aibom.json']],
]) {
    test(`upload with format ${format}`, { skip: !hasJq && 'jq not installed' }, () => {
        const { status, log, sent } = upload(files);
        assert.strictEqual(status, 0, log);
        const has = (f) => (files.includes(f) ? { file: f } : undefined);
        assert.deepStrictEqual(sent, JSON.parse(JSON.stringify({
            app: 'o/r', version: 'main', commit: 'abc', branch: 'main', cyclonedx: has('bom.cyclonedx.json'),
            stats: { critical: 0 }, spdx: has('bom.spdx.json'), aibom: has('aibom.json'), _source: 'github-action',
        })));
    });
}

test('upload with format spdx: says what to change, sends nothing', () => {
    const { status, log, sent } = upload(['bom.spdx.json']);
    assert.strictEqual(status, 1);
    assert.match(log, /::error title=SBOMix upload failed::The API needs the CycloneDX file/);
    assert.strictEqual(sent, null);
});
