'use strict';

// Base-image CVEs are counted once per image, however many build stages or
// Dockerfiles use it, and each image's line shows only its own CVEs.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');

// Stands in for Docker Hub and OSV: tag 1 has two CVEs, tag 2 has one of its own.
const FAKE_FETCH = `
const CVES = { 1: ['CVE-2026-0001', 'CVE-2026-0002'], 2: ['CVE-2026-0003'] };
const reply = (body) => ({ ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) });
global.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith('https://auth.docker.io/')) return reply({ token: 't' });
    if (u.startsWith('https://api.osv.dev/')) {
        const { queries } = JSON.parse(init.body);
        return reply({ results: queries.map((q) => ({ vulns: CVES[q.version].map((id) => ({ id })) })) });
    }
    const m = u.match(/^https:\\/\\/registry-1\\.docker\\.io\\/v2\\/example\\/app\\/(manifests|blobs)\\/(att-|sbom-)?(\\d)$/);
    if (!m) throw new Error('unexpected request ' + u);
    const [, , kind, tag] = m;
    if (!kind) return reply({ manifests: [
        { digest: 'img', platform: { os: 'linux', architecture: 'amd64' } },
        { digest: 'att-' + tag, annotations: { 'vnd.docker.reference.type': 'attestation-manifest', 'vnd.docker.reference.digest': 'img' } },
    ] });
    if (kind === 'att-') return reply({ layers: [{ digest: 'sbom-' + tag, annotations: { 'in-toto.io/predicate-type': 'https://spdx.dev/Document' } }] });
    return reply({ spdxVersion: 'SPDX-2.3', packages: [{ name: 'p', versionInfo: tag, externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:apk/alpine/p@' + tag }] }] });
};
`;

let tmp, repo;
before(() => {
    tmp  = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-base-'));
    repo = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repo, 'worker'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'fetch.js'), FAKE_FETCH);
    fs.writeFileSync(path.join(repo, 'requirements.txt'), 'requests==2.31.0\n');
    // example/app:1 three times over two files, example/app:2 once
    fs.writeFileSync(path.join(repo, 'Dockerfile'), 'FROM example/app:1 AS deps\nFROM example/app:2 AS build\nFROM example/app:1\n');
    fs.writeFileSync(path.join(repo, 'worker', 'Dockerfile'), 'FROM example/app:1\n');
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function scan(...flags) {
    const bin = path.join(__dirname, '..', 'bin', 'sbomix.js');
    const r = spawnSync(process.execPath, ['--require', path.join(tmp, 'fetch.js'), bin, repo,
        '--no-vulns', '--no-licenses', '--out', path.join(tmp, 'out'), ...flags], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    return r.stdout;
}

test('an image shared by stages and Dockerfiles is counted once', () => {
    const stats = JSON.parse(scan('--json'));
    assert.equal(stats.baseImageVulns, 3);
    assert.equal(stats.totalComponents, 3, 'requests and two images');
});

test('each image line shows that image\'s own CVEs, even when two tags share a name', () => {
    // eslint-disable-next-line no-control-regex
    const out = scan().replace(/\x1b\[\d+m/g, '');
    assert.deepEqual(out.match(/base: .*/g).map((l) => l.replace(/\s+/g, ' ').replace('⚠ ', '')), [
        'base: example/app:1 · 2 CVEs',
        'base: example/app:2 · 1 CVEs',
        'base: example/app:1 · 2 CVEs',
    ]);
    assert.match(out, /3 base-image CVEs/);
});
