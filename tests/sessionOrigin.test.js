'use strict';

// A change made with the session cookie must come from the dashboard's own page.
// SameSite=Strict alone also lets in other hosts under the same domain. The
// database is stubbed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const db  = require('../src/api/db');
const app = require('../src/api/app');

const COOKIE = `sbomix_session=${'a'.repeat(64)}`;
let server, port, created;

before(async () => {
    db.query = async (sql) => {
        if (/FROM dashboard_sessions s/.test(sql)) return { rows: [{ id: 'org_1', name: 'Acme' }] };
        if (/FROM api_keys k/.test(sql)) {
            return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'Acme', expires_at: null, expired: false }] };
        }
        if (/INSERT INTO api_keys/.test(sql)) { created++; return { rows: [{ id: 'k1' }] }; }
        return { rows: [] };
    };
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    port = server.address().port;
});

after(async () => {
    server.close();
    delete process.env.CORS_ORIGIN;
    await db.pool.end().catch(() => {});
});

beforeEach(() => { created = 0; delete process.env.CORS_ORIGIN; });

// fetch() doesn't let a caller set Sec-Fetch-Site or Host, so this uses http.
function send(method, headers) {
    return new Promise((resolve, reject) => {
        const req = http.request({ host: '127.0.0.1', port, path: '/api/v1/keys', method, headers }, (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
        });
        req.on('error', reject);
        req.end();
    });
}

const OWN = { cookie: COOKIE, host: 'api.example.com' };

for (const [name, headers] of [
    ['another host under the same domain', { 'sec-fetch-site': 'same-site', origin: 'https://www.example.com' }],
    ['another site',                       { 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' }],
    ['an older browser, another host',     { origin: 'https://www.example.com' }],
    ['an older browser, a longer name',    { origin: 'https://api.example.com.evil.test' }],
    ['a sandboxed page',                   { origin: 'null' }],
]) {
    test(`refused: ${name}`, async () => {
        assert.strictEqual(await send('POST', { ...OWN, ...headers }), 403);
        assert.strictEqual(created, 0);
    });
}

for (const [name, headers] of [
    ['the dashboard',                      { 'sec-fetch-site': 'same-origin', origin: 'https://api.example.com' }],
    ['the dashboard, in an older browser', { origin: 'https://api.example.com' }],
    ['a script that sends the cookie',     {}],
]) {
    test(`allowed: ${name}`, async () => {
        assert.strictEqual(await send('POST', { ...OWN, ...headers }), 201);
        assert.strictEqual(created, 1);
    });
}

test('allowed: a separate dashboard named in CORS_ORIGIN, and only that one', async () => {
    process.env.CORS_ORIGIN = 'https://dash.example.com';
    assert.strictEqual(await send('POST', { ...OWN, 'sec-fetch-site': 'same-site', origin: 'https://dash.example.com' }), 201);
    assert.strictEqual(await send('POST', { ...OWN, 'sec-fetch-site': 'same-site', origin: 'https://www.example.com' }), 403);
});

test('reading, and an API key, work from anywhere', async () => {
    const elsewhere = { 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' };
    assert.strictEqual(await send('GET', { ...OWN, ...elsewhere }), 200);
    assert.strictEqual(await send('POST', { authorization: 'Bearer key', ...elsewhere }), 201);
});
