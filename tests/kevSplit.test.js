'use strict';

// src/kev.js ships in the npm CLI, which has no database. It must load without
// the API's db module or pg, and fetchKEVSet must still work on its own.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

test('the CLI KEV module loads without the database layer', () => {
    const kev = path.join(__dirname, '..', 'src', 'kev.js');
    const loaded = execFileSync(process.execPath, ['-e',
        `require(${JSON.stringify(kev)}); console.log(Object.keys(require.cache).filter((k) => /[\\\\/](pg|api)[\\\\/]/.test(k)).length)`,
    ], { encoding: 'utf8' }).trim();
    assert.equal(loaded, '0');
});

test('fetchKEVSet returns the CVE ids, or null with no key', async () => {
    const { fetchKEVSet } = require('../src/kev');
    const realFetch = global.fetch, realKey = process.env.KATZILLA_API_KEY;
    try {
        delete process.env.KATZILLA_API_KEY;
        assert.equal(await fetchKEVSet(), null);

        process.env.KATZILLA_API_KEY = 'test';
        global.fetch = async () => ({ ok: true, json: async () => ({ data: { vulnerabilities: [{ cveID: 'CVE-2024-1' }, { cveID: 'CVE-2024-2' }] } }) });
        assert.deepEqual([...await fetchKEVSet()], ['CVE-2024-1', 'CVE-2024-2']);
    } finally {
        global.fetch = realFetch;
        if (realKey === undefined) delete process.env.KATZILLA_API_KEY; else process.env.KATZILLA_API_KEY = realKey;
    }
});
