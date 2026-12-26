'use strict';

// Pure helpers behind the ingest transaction: one row per purl, one row per
// (component, advisory), and an AI summary taken from the AI-BOM itself.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');

const { dedupeComponents, buildVulnRows, deriveAiSummary, trimAibom, isOldForm } = require('../src/api/services/ingestService');

describe('dedupeComponents', () => {
    test('keeps one component per purl, first wins', () => {
        const out = dedupeComponents([
            { purl: 'pkg:npm/a@1', name: 'a', scope: 'required' },
            { purl: 'pkg:npm/b@1', name: 'b' },
            { purl: 'pkg:npm/a@1', name: 'a', scope: 'optional' },
        ]);
        assert.deepEqual(out.map((c) => c.purl), ['pkg:npm/a@1', 'pkg:npm/b@1']);
        assert.equal(out[0].scope, 'required');
    });

    test('an installed package goes before the project\'s own with the same purl', () => {
        const own = { purl: 'pkg:npm/a@1', properties: [{ name: 'sbomix:localPath', value: 'packages/a' }] };
        const installed = { purl: 'pkg:npm/a@1' };
        for (const list of [[own, installed], [installed, own], [own, installed, own]]) assert.deepEqual(dedupeComponents(list), [installed]);
        assert.deepEqual(dedupeComponents([own, own]), [own]);
    });

    test('drops entries without a string purl, and tolerates a missing list', () => {
        assert.deepEqual(dedupeComponents([{ name: 'x' }, { purl: 42 }, null, { purl: '' }]), []);
        assert.deepEqual(dedupeComponents(undefined), []);
    });
});

describe('buildVulnRows', () => {
    const ids = new Map([['pkg:npm/a@1', 'c-a'], ['pkg:npm/b@1', 'c-b']]);

    test('one row per (component, advisory) across repeated affects and entries', () => {
        const rows = buildVulnRows([
            { id: 'GHSA-1', affects: [{ ref: 'pkg:npm/a@1' }, { ref: 'pkg:npm/a@1' }, { ref: 'pkg:npm/b@1' }] },
            { id: 'GHSA-1', affects: [{ ref: 'pkg:npm/a@1' }] },
        ], ids);
        assert.deepEqual(rows.map((r) => `${r.compId}:${r.osvId}`).sort(), ['c-a:GHSA-1', 'c-b:GHSA-1']);
    });

    test('skips entries without an id and refs it does not know', () => {
        const rows = buildVulnRows([
            { affects: [{ ref: 'pkg:npm/a@1' }] },
            { id: 'GHSA-2', affects: [{ ref: 'pkg:npm/unknown@1' }] },
        ], ids);
        assert.equal(rows.length, 0);
    });

    test('an unknown severity is stored as none, so it cannot replace a known one', () => {
        const [row] = buildVulnRows([{ id: 'GHSA-x', ratings: [{ severity: 'unknown' }], affects: [{ ref: 'pkg:npm/a@1' }] }],
            new Map([['pkg:npm/a@1', 'c1']]));
        assert.equal(row.severity, null);
    });

    test('keeps the CVE id and the first rating', () => {
        const [row] = buildVulnRows([{
            id: 'GHSA-3', advisories: [{ title: 'CVE-2025-1' }],
            ratings: [{ severity: 'critical', score: 9.8 }],
            affects: [{ ref: 'pkg:npm/a@1' }],
        }], ids);
        assert.equal(row.cveId, 'CVE-2025-1');
        assert.equal(row.severity, 'CRITICAL');
        assert.equal(row.cvssScore, 9.8);
    });
});

describe('deriveAiSummary', () => {
    const aibom = {
        components: [
            { aiMetadata: { role: 'model-weights' } },
            { aiMetadata: { role: 'code-reference' } },
            { aiMetadata: { role: 'framework' } },
        ],
        threats: [{ severity: 'CRITICAL' }, { severity: 'critical' }, { severity: 'HIGH' }],
        agentic: { boundaries: { leastAgencyScore: 40 } },
    };

    test('counts come from the AI-BOM, not from what the client claims', () => {
        const out = deriveAiSummary(aibom, { aiModels: 0, aiThreats: 0, aiCritical: 0, leastAgencyScore: 100 });
        assert.deepEqual(out, { aiModels: 2, aiThreats: 3, aiCritical: 2, leastAgencyScore: 40 });
    });

    test('an out-of-range or fractional score is stored as null', () => {
        for (const bad of [101, -1, 55.5, '40', null]) {
            const out = deriveAiSummary({ ...aibom, agentic: { boundaries: { leastAgencyScore: bad } } }, {});
            assert.equal(out.leastAgencyScore, null, `score ${JSON.stringify(bad)}`);
        }
    });

    test('without an AI-BOM, client stats are used but must be sane integers', () => {
        assert.deepEqual(
            deriveAiSummary(null, { aiModels: 3, aiThreats: 1, aiCritical: 1, leastAgencyScore: 70 }),
            { aiModels: 3, aiThreats: 1, aiCritical: 1, leastAgencyScore: 70 },
        );
        assert.deepEqual(
            deriveAiSummary(null, { aiModels: 1.5, aiThreats: -2, aiCritical: 'x', leastAgencyScore: 999 }),
            { aiModels: 0, aiThreats: 0, aiCritical: 0, leastAgencyScore: null },
        );
    });
});

test('trimAibom takes any list of servers, and keeps the rest of the document', () => {
    const doc = (mcpServers) => ({ components: [1], agentic: { prompts: [2], mcpServers } });
    const stored = (aibom) => JSON.parse(JSON.stringify(trimAibom(aibom)));
    const trimmed = (servers) => stored(doc(servers)).agentic.mcpServers;
    const server = { name: 'db', command: 'npx', transport: 'stdio', url: null, authVars: [] };
    assert.deepEqual(stored(doc([{ ...server, args: ['FAKE'], more: 'FAKE' }])), doc([server]));
    assert.deepEqual(trimmed([[1, 1, 1]]), [{ command: null, transport: 'stdio', url: null, authVars: [] }]);
    assert.deepEqual(trimmed([{ ...server, authVars: ['API_TOKEN=FAKE', 5] }])[0].authVars, ['API_TOKEN']);
    assert.equal(trimmed([{ ...server, authVars: Array(5000).fill('A') }])[0].authVars.length, 100);
    assert.deepEqual(trimAibom({ components: [null, { aiMetadata: { command: '/bin/npx -y x --key FAKE' } }] }), { components: [null, { aiMetadata: { command: 'npx' } }] });
    assert.deepEqual(trimmed([null, 1, 'x', { ...server, transport: { toString: 1 }, url: { toString: 1 }, command: 5 }]), [{ ...server, transport: 'http/sse', command: null }]);
    assert.equal(trimmed(Array(5000).fill({})).length, 1000);
    for (const odd of [null, undefined]) assert.equal(trimAibom(odd), null);
    for (const odd of [{}, { agentic: null }, { agentic: { mcpServers: 5 } }]) assert.deepEqual(trimAibom(odd), odd);
});

test('a very long command line does not hold up the API', () => {
    const args = ['a@1', 'x '.repeat(4.5e6)];
    const upload = { cyclonedx: { metadata: { tools: { components: [{ name: 'sbomix', version: '2.4.0' }] } } }, aibom: { agentic: { mcpServers: [{ name: 'db', command: 'npx', args }] } } };
    const start = performance.now();
    assert.equal(isOldForm(upload), false);
    trimAibom(upload.aibom);
    assert.ok(performance.now() - start < 400, `${performance.now() - start} ms`);
});

test('isOldForm finds names and versions that an older CLI took from settings', () => {
    const from = (version, name = 'sbomix') => ({ metadata: { tools: { components: [{ name, version }] } } });
    const model = (name, type = 'machine-learning-model', cli = from('2.4.0')) => ({ cyclonedx: { ...cli, components: [{ type, name }] } });
    const mcp = (version, command, args, name = 'db') => ({ cyclonedx: { ...from('2.4.0'), components: [{ type: 'application', name: `mcp:${name}`, version }] }, aibom: { agentic: { mcpServers: [{ name, command, args }] } } });
    const old = [model('https://user:x@h.example.com/m'), model('https://h.example.com/m?t=x', 'data'), model('OPENAI_KEY=x'), model('gpt-4o OPENAI_KEY=x'), model('org/m?token=x'), model('org/m?x&token=x'), model('org/m?a.b=x'), mcp('10.0.0.1/x?password=x', 'npx', []), mcp('unpinned', 'npx', [], 'https://h.example.com/x/sse'),
        ...[['--password', 'Admin@123'], ['--token=x@123'], ['-p', 'Admin@123'], ['-pAdmin@123'], ['--pw', 'Admin@123'], ['Admin@123'], ['DB_PASSWORD=Admin@123']].map((args) => mcp('123', 'npx', ['a', ...args])),
        mcp('123', 'bash', ['-c', 'npx a --password Admin@123'])];
    for (const upload of old) assert.equal(isOldForm(upload), true, JSON.stringify(upload));
    for (const cli of [from('2.4.1'), from('2.5.0'), from('3.0.0'), from('10.0.0'), from('1.0.0', 'other'), {}, { metadata: { tools: [null, { name: 'other' }] } }]) {
        for (const upload of old) assert.equal(isOldForm({ ...upload, cyclonedx: { ...upload.cyclonedx, metadata: undefined, ...cli } }), false, JSON.stringify([cli, upload]));
    }
    for (const version of ['0.3.1', '1.0.4', '2.0.0', '2.3.1']) assert.equal(isOldForm(model('OPENAI_KEY=x', undefined, { metadata: { tools: [{ name: 'sbomix', version }] } })), true, version);
    for (const fine of [model('org/model'), model('gpt-4o'), model('https://huggingface.co/org/model'), model('./out//ckpt@1'), model('org/m?rev'), model('prompt:a=b.md', 'data'), model('https://h.example.com/m?t=x', 'library'),
        mcp('1.2.3', 'npx', ['-y', '@a/b@1.2.3']), mcp('1.2.3', 'uvx', ['--from', 'git+https://git.example.com/a@1.2.3', 'a']), mcp('unpinned'), mcp('1.0.0rc1', 'npx', [null, { toString: 1 }]),
        {}, { cyclonedx: { ...from('2.4.0'), components: [null, {}] }, aibom: { agentic: { mcpServers: [null, 5, []] } } }]) assert.equal(isOldForm(fine), false, JSON.stringify(fine));
});
