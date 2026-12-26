'use strict';

// DELETE /api/v1/account: every subscription Stripe holds for the org is cancelled
// before the org is deleted, a failed cancel keeps the org, and a checkout that
// lands mid-delete is caught. db.query and the Stripe client are stubbed, so no
// database or Stripe account is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = 'sk_test_placeholder';   // never used: the client is stubbed below

const db = require('../src/api/db');
const { stripe } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const keys = require('../src/api/routes/keys');

// reads: what each SELECT of the stored subscription returns, in turn (a value, or
// GONE for no org row). deletes: rowCount of each conditional DELETE, in turn.
const GONE = Symbol('gone');
let server, base, calls, reads, deletes, found, cancel, current;

before(async () => {
    db.query = async (sql, params) => {
        if (/FROM api_keys k/.test(sql)) return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'o' }] };
        if (/SELECT stripe_subscription_id FROM organizations/.test(sql)) {
            const v = reads.length > 1 ? reads.shift() : reads[0];
            return { rows: v === GONE ? [] : [{ stripe_subscription_id: v }] };
        }
        if (/DELETE FROM organizations/.test(sql)) {
            calls.push(['delete', params[0], params[1]]);
            return { rows: [], rowCount: deletes.length > 1 ? deletes.shift() : deletes[0] };
        }
        return { rows: [], rowCount: 1 };
    };
    stripe.subscriptions.search   = async (q, opts) => { calls.push(['search', q.query, opts.timeout]); return found(); };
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
    calls = [];
    reads = [null];
    deletes = [1];
    found = async () => ({ data: [] });
    cancel = async (id) => ({ id, status: 'canceled' });
    current = 'active';
});

const stripeError = (code) => Object.assign(new Error(`stripe ${code}`), { code });
const kinds = () => calls.map(([c]) => c);

function remove(confirm = 'delete my account') {
    return fetch(`${base}/api/v1/account`, {
        method: 'DELETE',
        headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
        body: JSON.stringify({ confirm }),
    });
}

test('an org with no subscription is searched, then deleted, and the session cookie cleared', async () => {
    const r = await remove();
    assert.strictEqual(r.status, 204);
    assert.deepStrictEqual(calls, [
        ['search', "metadata['org_id']:'org_1'", 10_000],
        ['delete', 'org_1', null],
    ]);
    assert.match(r.headers.get('set-cookie'), /^__Host-sbomix_session=; HttpOnly; Secure; SameSite=Strict; Max-Age=0; Path=\/$/);
});

test('the stored subscription is cancelled before the org is deleted, and the delete is tied to it', async () => {
    reads = ['sub_live'];
    found = async () => ({ data: [{ id: 'sub_live', status: 'active' }] });
    assert.strictEqual((await remove()).status, 204);
    assert.deepStrictEqual(calls.slice(1), [['cancel', 'sub_live'], ['delete', 'org_1', 'sub_live']]);
});

test('a second subscription only search knows about is cancelled too; ended ones are skipped', async () => {
    reads = ['sub_stored'];
    found = async () => ({ data: [
        { id: 'sub_stored', status: 'active' },
        { id: 'sub_second', status: 'trialing' },
        { id: 'sub_old',    status: 'canceled' },
    ] });
    assert.strictEqual((await remove()).status, 204);
    assert.deepStrictEqual(calls.filter(([c]) => c === 'cancel'), [['cancel', 'sub_stored'], ['cancel', 'sub_second']]);
});

test('a checkout stored mid-delete is cancelled on the next round, then the org goes', async () => {
    reads = [null, 'sub_new'];
    deletes = [0, 1];
    assert.strictEqual((await remove()).status, 204);
    assert.deepStrictEqual(kinds(), ['search', 'delete', 'search', 'cancel', 'delete']);
    assert.deepStrictEqual(calls.filter(([c]) => c === 'cancel'), [['cancel', 'sub_new']]);
});

test('billing that keeps changing ends in a 409 with nothing deleted', async () => {
    reads = ['sub_a'];
    deletes = [0];
    const r = await remove();
    assert.strictEqual(r.status, 409);
    assert.strictEqual(calls.filter(([c]) => c === 'delete').length, 3);
});

test('an org a parallel request already deleted is a 204', async () => {
    reads = [null, GONE];
    deletes = [0];
    assert.strictEqual((await remove()).status, 204);
});

test('a failed cancel or a failed search keeps the org and says so', async () => {
    reads = ['sub_live'];
    cancel = async () => { throw stripeError('api_connection_error'); };
    const r = await remove();
    assert.strictEqual(r.status, 502);
    assert.match((await r.json()).error, /nothing was deleted/);

    cancel = async (id) => ({ id, status: 'canceled' });
    found = async () => { throw stripeError('api_connection_error'); };
    assert.strictEqual((await remove()).status, 502);
    assert.ok(!kinds().includes('delete'), 'org deleted while Stripe may still bill it');
});

test('a subscription Stripe no longer has, or one already ended, does not block deletion', async () => {
    reads = ['sub_gone'];
    cancel = async () => { throw stripeError('resource_missing'); };
    assert.strictEqual((await remove()).status, 204);

    for (const status of ['canceled', 'incomplete_expired']) {
        current = status;
        cancel = async () => { throw stripeError('subscription_canceled'); };
        assert.strictEqual((await remove()).status, 204, status);
    }
    assert.strictEqual(calls.filter(([c]) => c === 'delete').length, 3);
});

test('a cancel that fails on a subscription still running keeps the org, even if the retry read fails', async () => {
    reads = ['sub_live'];
    cancel = async () => { throw stripeError('rate_limit'); };
    assert.strictEqual((await remove()).status, 502);

    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async () => { throw stripeError('api_connection_error'); };
    try {
        assert.strictEqual((await remove()).status, 502);
    } finally {
        stripe.subscriptions.retrieve = realRetrieve;
    }
    assert.ok(!kinds().includes('delete'));
});

test('without the confirm phrase nothing is cancelled or deleted', async () => {
    reads = ['sub_live'];
    assert.strictEqual((await remove('yes')).status, 400);
    assert.deepStrictEqual(calls, []);
});
