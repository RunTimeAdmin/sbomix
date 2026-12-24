'use strict';

// The session cookie is SameSite=Strict, so a browser leaves it out when another
// site (Stripe after a payment, a webmail link) opens /dashboard. That request
// must get the page that opens the dashboard again, not the login page.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs   = require('node:fs');
const path = require('node:path');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder';

const app = require('../src/api/app');
const db  = require('../src/api/db');

const SCRIPT = '/js/dashboard-return.js';
let server;

before(async () => {
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

// http, not fetch: a browser sets Sec-Fetch-Site itself, so fetch may not pass it on.
function get(url, headers = {}) {
    return new Promise((resolve, reject) => {
        http.get({ host: '127.0.0.1', port: server.address().port, path: url, headers }, (res) => {
            let body = '';
            res.on('data', (d) => { body += d; }).on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
        }).on('error', reject);
    });
}

test('coming back from another site opens the dashboard again instead of the login page', async () => {
    const r = await get('/dashboard?upgraded=1', { 'sec-fetch-site': 'cross-site' });
    assert.equal(r.status, 200);
    assert.ok(r.body.includes(`<script src="${SCRIPT}"></script>`), r.body);
    assert.equal(r.headers['cache-control'], 'no-store');
    assert.match(r.headers['content-security-policy'], /script-src 'self'(;|$)/);
    assert.ok(r.body.includes('<a href="/dashboard">'), 'a way on if the script does not load');
    assert.equal(r.headers['x-frame-options'], 'SAMEORIGIN');
    // Without this, a site that opened the dashboard in a popup could tell from
    // window.opener whether the visitor is signed in.
    assert.equal(r.headers['cross-origin-opener-policy'], 'same-origin');
    assert.equal((await get(SCRIPT)).status, 200);
});

test('signed out: every other way of opening the dashboard goes to the login page', async () => {
    // same-origin is also the second request the return page makes, so it cannot loop.
    for (const site of ['same-origin', 'same-site', 'none', undefined]) {
        const r = await get('/dashboard', site ? { 'sec-fetch-site': site } : {});
        assert.equal(r.status, 302, String(site));
        assert.equal(r.headers.location, '/login', String(site));
    }
});

function runScript(search) {
    const went = [];
    const window = { location: { search, replace: (url) => went.push(url) } };
    new Function('window', fs.readFileSync(path.join(__dirname, '../src/api', SCRIPT), 'utf8'))(window);
    return went;
}

test('the return page keeps the upgraded message and passes nothing else on', () => {
    assert.deepEqual(runScript('?upgraded=1'), ['/dashboard?upgraded=1']);
    assert.deepEqual(runScript(''), ['/dashboard']);
    assert.deepEqual(runScript('?upgraded=1&next=https://evil.example/#x'), ['/dashboard?upgraded=1']);
    assert.deepEqual(runScript('?upgraded=%3Cscript%3E'), ['/dashboard']);
});
