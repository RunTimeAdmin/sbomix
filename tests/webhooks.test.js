'use strict';

// Stripe checkout webhook: the plan changes only once payment has settled.
// db.query and the Stripe client are stubbed, so no database or Stripe account is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');

process.env.STRIPE_SECRET_KEY     = 'sk_test_placeholder';   // never used: the client is stubbed below
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test';
process.env.STRIPE_PRICE_TEAM_MONTHLY = 'price_team_test';   // one of our prices; the stub's price_x is not

const db = require('../src/api/db');
const { stripe } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const emailService = require('../src/api/services/emailService');
const sentEmails = [];
emailService.sendEmail = async (msg) => { sentEmails.push(msg); };   // before webhooks destructures it
const webhooks = require('../src/api/routes/webhooks');

let server, base, queries;
// The route's look-up of an earlier delivery, before it calls Stripe.
const isPrecheck = (sql) => /^\s*SELECT 1 FROM stripe_events/.test(sql);
let eventSeq = 0;

before(async () => {
    stripe.webhooks.constructEvent = (body) => JSON.parse(body.toString());
    stripe.subscriptions.retrieve  = async (id) => ({
        id, status: 'active', current_period_end: 1_900_000_000,
        items: { data: [{ price: { id: 'price_x' } }] },
    });
    db.query = async (sql, params) => { queries.push({ sql, params }); return { rows: [], rowCount: isPrecheck(sql) ? 0 : 1 }; };
    // The handler runs in db.tx. This client uses whatever db.query is at call
    // time, so a test that swaps db.query still sees every query.
    db.tx = async (fn) => fn({ query: (sql, params) => db.query(sql, params) });

    const app = express();
    app.use(webhooks);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { queries = []; });

function send(type, session) {
    const body = JSON.stringify({ id: `evt_${++eventSeq}`, type, data: { object: {
        mode: 'subscription', subscription: 'sub_1', customer: 'cus_1',
        metadata: { org_id: 'org_1' }, ...session,
    } } });
    return new Promise((resolve, reject) => {
        const req = http.request(`${base}/webhooks/stripe`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'stripe-signature': 't=1,v1=x' },
        }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
        req.on('error', reject);
        req.end(body);
    });
}

const planUpdates = () => queries.filter((q) => /SET plan = \$1/.test(q.sql));

test('unpaid checkout (delayed payment) does not upgrade the plan', async () => {
    assert.strictEqual(await send('checkout.session.completed', { payment_status: 'unpaid' }), 200);
    assert.strictEqual(planUpdates().length, 0);
});

test('paid and trial checkouts upgrade the plan', async () => {
    await send('checkout.session.completed', { payment_status: 'paid' });
    await send('checkout.session.completed', { payment_status: 'no_payment_required' });
    assert.strictEqual(planUpdates().length, 2);
});

test('async_payment_succeeded upgrades the plan', async () => {
    await send('checkout.session.async_payment_succeeded', { payment_status: 'paid' });
    assert.strictEqual(planUpdates().length, 1);
    assert.strictEqual(planUpdates()[0].params[5], 'org_1');
});

test('trial-ending email escapes the org name and states the renewal terms', async () => {
    const realQuery = db.query;
    db.query = async (sql) => (isPrecheck(sql) ? { rows: [], rowCount: 0 }
        : { rows: [{ name: '<img src=x onerror=alert(1)>', email: 'o@example.com', plan: 'team' }], rowCount: 1 });
    try {
        const body = JSON.stringify({ type: 'customer.subscription.trial_will_end',
            data: { object: { id: 'sub_1', trial_end: 1_900_000_000,
                items: { data: [{ price: { unit_amount: 99000, recurring: { interval: 'year' } } }] } } } });
        await new Promise((resolve, reject) => {
            const req = http.request(`${base}/webhooks/stripe`, { method: 'POST',
                headers: { 'Content-Type': 'application/json', 'stripe-signature': 't=1,v1=x' },
            }, (res) => { res.resume(); res.on('end', resolve); });
            req.on('error', reject);
            req.end(body);
        });
    } finally {
        db.query = realQuery;
    }
    assert.strictEqual(sentEmails.length, 1);
    assert.doesNotMatch(sentEmails[0].html, /<img/);
    assert.match(sentEmails[0].html, /&lt;img/);
    assert.match(sentEmails[0].html, /charged \$990 per year plus any tax .* renews automatically until you cancel/);
});

// Send any event object (send() above builds checkout sessions only).
function sendEvent(event) {
    return new Promise((resolve, reject) => {
        const req = http.request(`${base}/webhooks/stripe`, { method: 'POST',
            headers: { 'Content-Type': 'application/json', 'stripe-signature': 't=1,v1=x' },
        }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
        req.on('error', reject);
        req.end(JSON.stringify(event));
    });
}

test('a redelivered event is skipped before Stripe is called', async () => {
    const realQuery = db.query;
    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async () => { throw new Error('subscription gone'); };
    db.query = async (sql, params) => { queries.push({ sql, params }); return { rows: [], rowCount: 1 }; };
    try {
        const status = await sendEvent({ id: 'evt_seen', type: 'invoice.payment_succeeded', data: { object: { subscription: 'sub_1' } } });
        assert.strictEqual(status, 200);
    } finally {
        db.query = realQuery;
        stripe.subscriptions.retrieve = realRetrieve;
    }
    assert.strictEqual(queries.length, 1);
    assert.ok(isPrecheck(queries[0].sql));
});

test('a duplicate that loses the claim race is skipped: no email and no writes', async () => {
    const realQuery = db.query;
    const emailsBefore = sentEmails.length;
    // The other delivery has not committed when this one looks, then holds the claim.
    db.query = async (sql, params) => {
        queries.push({ sql, params });
        if (isPrecheck(sql) || /INSERT INTO stripe_events/.test(sql)) return { rows: [], rowCount: 0 };
        return { rows: [{ name: 'Org', email: 'o@example.com', plan: 'team' }], rowCount: 1 };
    };
    try {
        const status = await sendEvent({ id: 'evt_dup', type: 'customer.subscription.trial_will_end',
            data: { object: { id: 'sub_1', trial_end: 1_900_000_000 } } });
        assert.strictEqual(status, 200);
    } finally {
        db.query = realQuery;
    }
    assert.strictEqual(sentEmails.length, emailsBefore);
    assert.deepStrictEqual(queries.map((q) => q.sql.trim().split(/\s+/)[0]), ['SELECT', 'INSERT']);
});

test('invoice events write the status Stripe reports now, not one the event implies', async () => {
    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async (id) => ({ id, status: 'unpaid' });
    try {
        await sendEvent({ id: 'evt_inv1', type: 'invoice.payment_succeeded', data: { object: { subscription: 'sub_9' } } });
        await sendEvent({ id: 'evt_inv2', type: 'invoice.payment_failed',    data: { object: { subscription: 'sub_9' } } });
    } finally {
        stripe.subscriptions.retrieve = realRetrieve;
    }
    const updates = queries.filter((q) => /SET subscription_status = \$1/.test(q.sql));
    assert.strictEqual(updates.length, 2);
    for (const u of updates) assert.deepStrictEqual(u.params, ['unpaid', 'sub_9']);
});

test('an invoice in the 2025-03-31+ shape (subscription under parent) is applied too', async () => {
    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async (id) => ({ id, status: 'past_due' });
    try {
        await sendEvent({ id: 'evt_inv_basil', type: 'invoice.payment_failed',
            data: { object: { parent: { type: 'subscription_details', subscription_details: { subscription: 'sub_7' } } } } });
    } finally {
        stripe.subscriptions.retrieve = realRetrieve;
    }
    const upd = queries.find((q) => /SET subscription_status = \$1/.test(q.sql));
    assert.ok(upd, 'no status written');
    assert.deepStrictEqual(upd.params, ['past_due', 'sub_7']);
});

test('subscription.updated writes the current subscription, not the event snapshot', async () => {
    const realQuery = db.query;
    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async (id) => ({ id, status: 'canceled', current_period_end: 1_900_000_000,
        items: { data: [{ price: { id: 'price_x' } }] } });
    db.query = async (sql, params) => { queries.push({ sql, params }); return isPrecheck(sql) ? { rows: [], rowCount: 0 } : { rows: [{ id: 'org_1' }], rowCount: 1 }; };
    try {
        await sendEvent({ id: 'evt_upd', type: 'customer.subscription.updated',
            data: { object: { id: 'sub_1', status: 'active', items: { data: [{ price: { id: 'price_x' } }] } } } });
    } finally {
        db.query = realQuery;
        stripe.subscriptions.retrieve = realRetrieve;
    }
    const upd = queries.find((q) => /SET plan = COALESCE/.test(q.sql));
    assert.ok(upd, 'no update written');
    assert.strictEqual(upd.params[1], 'canceled');
});

test('a handler error is a 500, so Stripe retries the event', async () => {
    const realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async () => { throw new Error('Stripe is down'); };
    try {
        const status = await sendEvent({ id: 'evt_err', type: 'invoice.payment_succeeded', data: { object: { subscription: 'sub_1' } } });
        assert.strictEqual(status, 500);
    } finally {
        stripe.subscriptions.retrieve = realRetrieve;
    }
});

// Paid, then deleted the account before this event arrived.
async function withDeletedOrg({ orgExists = false, updateMatches = true, cancel, price = 'price_team_test' }, fn) {
    const realQuery = db.query, realCancel = stripe.subscriptions.cancel, realRetrieve = stripe.subscriptions.retrieve;
    stripe.subscriptions.retrieve = async (id) => ({
        id, status: 'active', current_period_end: 1_900_000_000, items: { data: [{ price: { id: price } }] },
    });
    const cancelled = [];
    db.query = async (sql, params) => {
        queries.push({ sql, params });
        if (isPrecheck(sql)) return { rows: [], rowCount: 0 };
        if (/SELECT stripe_subscription_id FROM organizations/.test(sql)) return { rows: orgExists ? [{ stripe_subscription_id: null }] : [], rowCount: orgExists ? 1 : 0 };
        if (/SET plan = \$1/.test(sql)) return { rows: [], rowCount: updateMatches ? 1 : 0 };
        return { rows: [], rowCount: 1 };
    };
    stripe.subscriptions.cancel = async (id) => { cancelled.push(id); return cancel ? cancel(id) : { id, status: 'canceled' }; };
    try {
        return { status: await fn(), cancelled };
    } finally {
        db.query = realQuery;
        stripe.subscriptions.cancel = realCancel;
        stripe.subscriptions.retrieve = realRetrieve;
    }
}

const claims = () => queries.filter((q) => /INSERT INTO stripe_events/.test(q.sql)).length;

test('a paid checkout for an org deleted since paying cancels the subscription and writes no plan', async () => {
    for (const type of ['checkout.session.completed', 'checkout.session.async_payment_succeeded']) {
        queries = [];
        const { status, cancelled } = await withDeletedOrg({}, () => send(type, { payment_status: 'paid' }));
        assert.strictEqual(status, 200, type);
        assert.deepStrictEqual(cancelled, ['sub_1'], type);
        assert.strictEqual(planUpdates().length, 0, type);
    }
});

test('a checkout without our org_id, or for a price that is not ours, is never cancelled', async () => {
    const noOrg = await withDeletedOrg({}, () => send('checkout.session.completed', { payment_status: 'paid', metadata: {} }));
    assert.strictEqual(noOrg.status, 200);
    assert.deepStrictEqual(noOrg.cancelled, []);

    const otherPrice = await withDeletedOrg({ price: 'price_someone_else' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(otherPrice.status, 200);
    assert.deepStrictEqual(otherPrice.cancelled, []);
    assert.strictEqual(planUpdates().length, 0);
});

test('if Stripe cannot cancel it, the event is not claimed, so Stripe retries', async () => {
    const down = async () => { throw Object.assign(new Error('stripe down'), { code: 'api_connection_error' }); };
    const { status } = await withDeletedOrg({ cancel: down }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(status, 500);
    assert.strictEqual(claims(), 0);
});

test('an org deleted between the check and the write fails the event, so the retry cancels it', async () => {
    const { status, cancelled } = await withDeletedOrg({ orgExists: true, updateMatches: false },
        () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(status, 500);
    assert.deepStrictEqual(cancelled, []);
});

// The org already has subscription `stored` (in state storedStatus, or 'missing'
// when Stripe no longer has it), and a checkout for sub_1 arrives.
async function withStoredSub({ stored, storedStatus = 'active', newStatus = 'trialing', price = 'price_team_test' }, fn) {
    const realQuery = db.query, realCancel = stripe.subscriptions.cancel, realRetrieve = stripe.subscriptions.retrieve;
    const shape = (id, status) => ({ id, status, current_period_end: 1_900_000_000, items: { data: [{ price: { id: price } }] } });
    stripe.subscriptions.retrieve = async (id) => {
        if (id !== stored) return shape(id, newStatus);
        if (storedStatus === 'missing') throw Object.assign(new Error('No such subscription'), { code: 'resource_missing' });
        if (storedStatus === 'unreachable') throw Object.assign(new Error('stripe down'), { code: 'api_connection_error' });
        return shape(id, storedStatus);
    };
    const cancelled = [];
    stripe.subscriptions.cancel = async (id) => { cancelled.push(id); return { id, status: 'canceled' }; };
    db.query = async (sql, params) => {
        queries.push({ sql, params });
        if (isPrecheck(sql)) return { rows: [], rowCount: 0 };
        if (/SELECT stripe_subscription_id FROM organizations/.test(sql)) return { rows: [{ stripe_subscription_id: stored }], rowCount: 1 };
        return { rows: [], rowCount: 1 };
    };
    try {
        return { status: await fn(), cancelled };
    } finally {
        db.query = realQuery;
        stripe.subscriptions.cancel = realCancel;
        stripe.subscriptions.retrieve = realRetrieve;
    }
}

test('a second checkout for an org with a live subscription is cancelled, and the org keeps the first', async () => {
    for (const storedStatus of ['active', 'trialing', 'past_due']) {
        for (const type of ['checkout.session.completed', 'checkout.session.async_payment_succeeded']) {
            queries = [];
            const { status, cancelled } = await withStoredSub({ stored: 'sub_first', storedStatus }, () => send(type, { payment_status: 'paid' }));
            assert.strictEqual(status, 200, `${storedStatus} ${type}`);
            assert.deepStrictEqual(cancelled, ['sub_1'], `${storedStatus} ${type}`);
            assert.strictEqual(planUpdates().length, 0, `${storedStatus} ${type}`);
        }
    }
});

test('a cancelled second subscription that was charged is logged as an error for a refund', async (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    t.mock.method(console, 'log', () => {});
    await withStoredSub({ stored: 'sub_first', newStatus: 'trialing' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(errors.mock.callCount(), 0, 'a trial charged nothing, so there is nothing to refund');
    await withStoredSub({ stored: 'sub_first', newStatus: 'active' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.match(errors.mock.calls.at(-1).arguments[0], /second subscription sub_1 cancelled\. If it took a payment, refund it by hand/);
});

test('a checkout replaces a stored subscription that has ended or that Stripe no longer has', async () => {
    for (const storedStatus of ['canceled', 'incomplete_expired', 'missing']) {
        queries = [];
        const { status, cancelled } = await withStoredSub({ stored: 'sub_old', storedStatus }, () => send('checkout.session.completed', { payment_status: 'paid' }));
        assert.strictEqual(status, 200, storedStatus);
        assert.deepStrictEqual(cancelled, [], storedStatus);
        assert.strictEqual(planUpdates().length, 1, storedStatus);
        assert.strictEqual(planUpdates()[0].params[6], 'sub_old', 'the write only goes through while sub_old is still the one stored');
    }
});

test('a redelivered checkout for the stored subscription itself is applied, not cancelled', async () => {
    const { status, cancelled } = await withStoredSub({ stored: 'sub_1' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(status, 200);
    assert.deepStrictEqual(cancelled, []);
    assert.strictEqual(planUpdates().length, 1);
});

test('a second subscription for a price that is not ours is left alone and not stored', async () => {
    const { status, cancelled } = await withStoredSub({ stored: 'sub_first', price: 'price_someone_else' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(status, 200);
    assert.deepStrictEqual(cancelled, []);
    assert.strictEqual(planUpdates().length, 0);
});

test('if Stripe cannot say whether the stored subscription is live, the event fails so Stripe retries', async () => {
    const { status, cancelled } = await withStoredSub({ stored: 'sub_first', storedStatus: 'unreachable' }, () => send('checkout.session.completed', { payment_status: 'paid' }));
    assert.strictEqual(status, 500);
    assert.deepStrictEqual(cancelled, []);
    assert.strictEqual(claims(), 0);
});

test('a checkout whose subscription has already ended is not stored, and any charge is logged', async (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    for (const newStatus of ['canceled', 'incomplete_expired']) {
        for (const stored of [null, 'sub_first']) {
            queries = [];
            const { status, cancelled } = await withStoredSub({ stored, newStatus }, () => send('checkout.session.completed', { payment_status: 'paid' }));
            assert.strictEqual(status, 200, `${newStatus} ${stored}`);
            assert.deepStrictEqual(cancelled, [], `${newStatus} ${stored}`);
            assert.strictEqual(planUpdates().length, 0, `${newStatus} ${stored}`);
            assert.match(errors.mock.calls.at(-1).arguments[0], /subscription sub_1 had already ended, not stored\. If it took a payment/);
        }
    }
});
