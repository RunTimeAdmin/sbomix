'use strict';

// Pages the API serves share an origin with the dashboard and its session
// cookie. Their CSP allows scripts from 'self' only, so an HTML-injection bug
// cannot run script. That holds only while no page needs an inline <script> or
// an on*= handler, which this file checks, along with the header itself.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('fs');
const path = require('path');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder';

const app = require('../src/api/app');
const db  = require('../src/api/db');

const API = path.join(__dirname, '..', 'src', 'api');
// A <script> with no src= and something other than whitespace after the tag.
const INLINE_SCRIPT = /<script\b(?![^>]*\bsrc\s*=)[^>]*>\s*[^<\s]/i;
const HANDLER       = /<[a-z][^>]*\son[a-z]+\s*=/i;

const jsFiles = (dir) => fs.readdirSync(path.join(API, dir)).filter((f) => f.endsWith('.js')).map((f) => path.join(dir, f));

for (const page of fs.readdirSync(API).filter((f) => f.endsWith('.html'))) {
    test(`${page}: no inline script or handler, and its local scripts exist`, () => {
        const html = fs.readFileSync(path.join(API, page), 'utf8');
        assert.doesNotMatch(html, INLINE_SCRIPT);
        assert.doesNotMatch(html, HANDLER);
        for (const [, src] of html.matchAll(/<script\b[^>]*\bsrc="(\/[^"]+)"/gi)) {
            assert.ok(fs.existsSync(path.join(API, src)), `missing ${src}`);
        }
    });
}

// Pages built in code: confirm pages, the GitHub callback, /recover, the report window.
for (const file of [...jsFiles('routes'), ...jsFiles('services'), 'dashboard.js']) {
    test(`${file}: builds no inline script`, () => {
        assert.doesNotMatch(fs.readFileSync(path.join(API, file), 'utf8'), INLINE_SCRIPT);
    });
}

let base, server;

before(async () => {
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

for (const p of ['/pricing', '/login', '/register', '/docs', '/recover', '/terms', '/why']) {
    test(`${p}: the CSP allows no inline script`, async () => {
        const r = await fetch(base + p);
        assert.equal(r.status, 200);
        const csp = r.headers.get('content-security-policy') || '';
        const scriptSrc = /(?:^|;)\s*script-src\s+([^;]*)/.exec(csp);
        assert.ok(scriptSrc, `no script-src in: ${csp}`);
        assert.doesNotMatch(scriptSrc[1], /unsafe-inline|unsafe-hashes/);
    });
}

test('page scripts are served as JavaScript, with no directory listing', async () => {
    for (const f of fs.readdirSync(path.join(API, 'js'))) {
        const r = await fetch(`${base}/js/${f}`);
        assert.equal(r.status, 200, f);
        assert.match(r.headers.get('content-type'), /javascript/, f);
    }
    assert.notEqual((await fetch(`${base}/js/`)).status, 200);
});
