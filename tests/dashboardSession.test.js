'use strict';

// dashboard.js: Sign out ends the session on the server, and a 204 (account
// deleted) reads as success, not as a failure to parse an empty body.

const { test } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../src/api/dashboard.js'), 'utf8').replace(/\r\n/g, '\n');

function slice(from, to) {
    const start = source.indexOf(from);
    const end   = source.indexOf(to, start);
    assert.ok(start >= 0 && end > start, `${from} not found`);
    return source.slice(start, end);
}

function load(fetchImpl) {
    const window = { location: { href: '/dashboard' } };
    const api = new Function('fetch', 'window', `const API = '';
        ${slice('async function apiFetch', '// ── Navigation')}
        ${slice('// The session cookie is HttpOnly', '// ── Dashboard (list view)')}
        return { apiFetch, logout };`)(fetchImpl, window);
    return { window, ...api };
}

test('Sign out deletes the server session, then goes to the login page', async () => {
    const calls = [];
    const { window, logout } = load(async (url, opts) => { calls.push([url, opts.method]); return { ok: true, status: 200 }; });
    await logout();
    assert.deepStrictEqual(calls, [['/api/v1/session', 'DELETE']]);
    assert.strictEqual(window.location.href, '/login');
});

test('Sign out still leaves the dashboard when the network call fails', async () => {
    const { window, logout } = load(async () => { throw new Error('offline'); });
    await logout();
    assert.strictEqual(window.location.href, '/login');
});

test('a 204 from the API is a success with no body', async () => {
    const { apiFetch } = load(async () => ({ ok: true, status: 204, json: async () => { throw new SyntaxError('Unexpected end of JSON input'); } }));
    assert.strictEqual(await apiFetch('/api/v1/account', { method: 'DELETE' }), null);
});
