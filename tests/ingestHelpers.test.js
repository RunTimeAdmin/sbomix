'use strict';

// Pure helpers behind the ingest transaction: one row per purl, one row per
// (component, advisory), and an AI summary taken from the AI-BOM itself.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');

const { dedupeComponents, buildVulnRows, deriveAiSummary, trimAibom } = require('../src/api/services/ingestService');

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
    const trimmed = (servers) => trimAibom(doc(servers)).agentic.mcpServers;
    const server = { name: 'db', command: 'npx', transport: 'stdio', url: null };
    assert.deepEqual(trimAibom(doc([{ ...server, args: ['FAKE'] }])), doc([server]));
    assert.deepEqual(trimmed([null, 1, 'x', { ...server, transport: { toString: 1 }, url: { toString: 1 }, command: 5 }]), [{ ...server, transport: 'http/sse', command: null }]);
    assert.equal(trimmed(Array(5000).fill({})).length, 1000);
    for (const odd of [null, undefined]) assert.equal(trimAibom(odd), null);
    for (const odd of [{}, { agentic: null }, { agentic: { mcpServers: 5 } }]) assert.deepEqual(trimAibom(odd), odd);
});
