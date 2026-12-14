'use strict';

// Error responses from the full app never carry a stack trace or the raw error.

const { test, before, after } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder';

const app = require('../src/api/app');
const db  = require('../src/api/db');

let server, base;

before(async () => {
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

test('POST with no body gets the route\'s own 400, not a TypeError', async () => {
    const r = await fetch(`${base}/api/v1/register`, { method: 'POST' });
    assert.strictEqual(r.status, 400);
    assert.doesNotMatch(await r.text(), /TypeError|at \//);
});

test('malformed JSON gets a plain 400 with no parser message or stack', async () => {
    const r = await fetch(`${base}/api/v1/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: '{',
    });
    assert.strictEqual(r.status, 400);
    assert.deepStrictEqual(await r.json(), { error: 'Bad request' });
});
