'use strict';

// DELETE /api/v1/account: a subscription is cancelled in Stripe before the org
// is deleted, and a failed cancel keeps the org. db.query and the Stripe client
// are stubbed, so no database or Stripe account is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = 'sk_test_placeholder';   // never used: the client is stubbed below

const db = require('../src/api/db');
const { stripe } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const keys = require('../src/api/routes/keys');

let server, base, subId, calls, cancel, current;

before(async () => {
    db.query = async (sql, params) => {
        if (/FROM api_keys k/.test(sql)) return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'o' }] };
        if (/SELECT stripe_subscription_id FROM organizations/.test(sql)) return { rows: [{ stripe_subscription_id: subId }] };
        if (/DELETE FROM organizations/.test(sql)) calls.push(['delete', params[0]]);
        return { rows: [], rowCount: 1 };
    };
    stripe.subscriptions.cancel   = async (id) => { calls.push(['cancel', id]); return cancel(id); };
    stripe.subscriptions.retrieve = async (id) => { calls.push(['retrieve', id]); return { id, status: current }; };

    const app = express();
    app.use(express.json());
    app.use(keys);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => {
    subId = null;
    calls = [];
    cancel = async (id) => ({ id, status: 'canceled' });
    current = 'active';
});

const stripeError = (code) => Object.assign(new Error(`stripe ${code}`), { code });

function remove(confirm = 'delete my account') {
    return fetch(`${base}/api/v1/account`, {
        method: 'DELETE',
        headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
        body: JSON.stringify({ confirm }),
    });
}

test('an org with no subscription is deleted, with no Stripe call, and the session cookie cleared', async () => {
    const r = await remove();
    assert.strictEqual(r.status, 204);
    assert.deepStrictEqual(calls, [['delete', 'org_1']]);
    assert.match(r.headers.get('set-cookie'), /^sbomix_session=; .*Max-Age=0/);
});

test('a subscription is cancelled in Stripe before the org is deleted', async () => {
    subId = 'sub_live';
    const r = await remove();
    assert.strictEqual(r.status, 204);
    assert.deepStrictEqual(calls, [['cancel', 'sub_live'], ['delete', 'org_1']]);
});

test('a failed cancel keeps the org and says so', async () => {
    subId = 'sub_live';
    cancel = async () => { throw stripeError('api_connection_error'); };
    const r = await remove();
    assert.strictEqual(r.status, 502);
    assert.match((await r.json()).error, /nothing was deleted/);
    assert.ok(!calls.some(([c]) => c === 'delete'), 'org deleted while Stripe may still bill it');
});

test('a subscription Stripe no longer has, or one already ended, does not block deletion', async () => {
    subId = 'sub_gone';
    cancel = async () => { throw stripeError('resource_missing'); };
    assert.strictEqual((await remove()).status, 204);

    calls = [];
    for (const status of ['canceled', 'incomplete_expired']) {
        current = status;
        cancel = async () => { throw stripeError('subscription_canceled'); };
        assert.strictEqual((await remove()).status, 204, status);
    }
    assert.strictEqual(calls.filter(([c]) => c === 'delete').length, 2);
});

test('a cancel that fails on a subscription still running keeps the org, even if the retry read fails', async () => {
    subId = 'sub_live';
    cancel = async () => { throw stripeError('rate_limit'); };
    assert.strictEqual((await remove()).status, 502);

    stripe.subscriptions.retrieve = async () => { throw stripeError('api_connection_error'); };
    try {
        assert.strictEqual((await remove()).status, 502);
    } finally {
        stripe.subscriptions.retrieve = async (id) => { calls.push(['retrieve', id]); return { id, status: current }; };
    }
    assert.ok(!calls.some(([c]) => c === 'delete'));
});

test('without the confirm phrase nothing is cancelled or deleted', async () => {
    subId = 'sub_live';
    assert.strictEqual((await remove('yes')).status, 400);
    assert.deepStrictEqual(calls, []);
});
