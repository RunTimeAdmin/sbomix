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

const COOKIE = `__Host-sbomix_session=${'a'.repeat(64)}`;
let server, port, changed;

before(async () => {
    db.query = async (sql) => {
        if (/FROM dashboard_sessions s/.test(sql)) return { rows: [{ id: 'org_1', name: 'Acme' }] };
        if (/FROM api_keys k/.test(sql)) {
            return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'Acme', expires_at: null, expired: false }] };
        }
        if (/^\s*(INSERT INTO api_keys|UPDATE)/.test(sql)) { changed++; return { rows: [{ id: 'k1' }], rowCount: 1 }; }
        return { rows: [] };
    };
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    port = server.address().port;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { changed = 0; delete process.env.CORS_ORIGIN; delete process.env.APP_URL; });

// fetch() doesn't let a caller set Sec-Fetch-Site or Host, so this uses http.
function send(method, headers, path = '/api/v1/keys', body = '') {
    return new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1', port, path, method,
            headers: { 'content-type': 'application/json', 'content-length': body.length, ...headers },
        }, (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
        });
        req.on('error', reject);
        req.end(body);
    });
}

const OWN = { cookie: COOKIE, host: 'api.example.com' };
const CHANGES = [
    ['POST',   '/api/v1/keys', '', 201],
    ['PATCH',  '/api/v1/account/settings', '{"vuln_alerts":false}', 200],
    ['DELETE', '/api/v1/keys/00000000-0000-4000-8000-000000000000', '', 200],
];
async function changes(headers) {
    const got = [];
    for (const [method, path, body] of CHANGES) got.push(await send(method, { ...OWN, ...headers }, path, body));
    return got;
}
const REFUSED = [403, 403, 403];
const ALLOWED = CHANGES.map((c) => c[3]);

for (const [name, headers] of [
    ['another host under the same domain', { 'sec-fetch-site': 'same-site', origin: 'https://www.example.com' }],
    ['another site',                       { 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' }],
    ['an older browser, another host',     { origin: 'https://www.example.com' }],
    ['an older browser, a longer name',    { origin: 'https://api.example.com.evil.test' }],
    ['a sandboxed page',                   { origin: 'null' }],
    ['a value we do not know',             { 'sec-fetch-site': 'new-value', origin: 'https://www.example.com' }],
]) {
    test(`refused: ${name}`, async () => {
        assert.deepStrictEqual(await changes(headers), REFUSED);
        assert.strictEqual(changed, 0);
    });
}

for (const [name, headers] of [
    ['the dashboard',                      { 'sec-fetch-site': 'same-origin', origin: 'https://api.example.com' }],
    ['the dashboard, in an older browser', { origin: 'https://api.example.com' }],
    ['a script that sends the cookie',     {}],
]) {
    test(`allowed: ${name}`, async () => {
        assert.deepStrictEqual(await changes(headers), ALLOWED);
        assert.strictEqual(changed, 3);
    });
}

test('allowed: an older browser behind a proxy that changes Host, when APP_URL is set', async () => {
    const headers = { host: '127.0.0.1:3080', origin: 'https://sbom.example.com:8443' };
    assert.deepStrictEqual(await changes(headers), REFUSED);
    process.env.APP_URL = 'https://sbom.example.com:8443/';
    assert.deepStrictEqual(await changes(headers), ALLOWED);
    assert.deepStrictEqual(await changes({ ...headers, origin: 'https://sbom.example.com' }), REFUSED);
});

test('refused: a sandboxed page, also when APP_URL is missing its https://', async () => {
    process.env.APP_URL = 'sbom.example.com:8443';
    assert.deepStrictEqual(await changes({ origin: 'null' }), REFUSED);
});

test('allowed: a separate dashboard named in CORS_ORIGIN, and only that one', async () => {
    process.env.CORS_ORIGIN = 'https://dash.example.com';
    assert.deepStrictEqual(await changes({ 'sec-fetch-site': 'same-site', origin: 'https://dash.example.com' }), ALLOWED);
    assert.deepStrictEqual(await changes({ 'sec-fetch-site': 'same-site', origin: 'https://www.example.com' }), REFUSED);
});

test('reading, and an API key, work from anywhere', async () => {
    const elsewhere = { 'sec-fetch-site': 'cross-site', origin: 'https://evil.test' };
    assert.strictEqual(await send('GET', { ...OWN, ...elsewhere }), 200);
    assert.strictEqual(await send('POST', { authorization: 'Bearer key', ...elsewhere }), 201);
});
