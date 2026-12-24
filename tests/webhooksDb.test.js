'use strict';

// The Stripe webhook route against a real Postgres: the event claim commits with
// the writes, rolls back with a failed write (so Stripe's retry applies the
// event), and makes a redelivery a no-op. The Stripe client and email are stubbed.
// Needs DATABASE_URL; skipped without it. CI runs it in the Postgres job.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');
const crypto = require('node:crypto');

process.env.STRIPE_SECRET_KEY     = process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder';   // the client is stubbed below
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test';
process.env.STRIPE_PRICE_TEAM_MONTHLY = 'price_team_test';   // one of our prices

const db = require('../src/api/db');
const { stripe } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const emailService = require('../src/api/services/emailService');
const sent = [];
let mailer = async (msg) => { sent.push(msg); };              // a test may swap this
emailService.sendEmail = (msg) => mailer(msg);                // before webhooks destructures it
const webhooks = require('../src/api/routes/webhooks');

const tag   = crypto.randomBytes(6).toString('hex');
const email = `webhookdb-${tag}@sbomix.test`;   // not integration-test-*: integration.test.js deletes those while this file runs
const subId = `sub_itest_${tag}`;
const eventIds = [];
let dbAvailable = false;
let server, base;
let retrieved = {};   // what the stubbed stripe.subscriptions.retrieve returns

before(async () => {
    try {
        await db.query('SELECT 1');
        dbAvailable = true;
    } catch {
        return;
    }
    stripe.webhooks.constructEvent = (body) => JSON.parse(body.toString());
    stripe.subscriptions.retrieve  = async (id) => ({
        id, status: 'active', current_period_end: 1_900_000_000,
        items: { data: [{ price: { id: 'price_x' } }] }, ...retrieved,
    });
    await db.query(
        `INSERT INTO organizations (name, email, api_key, plan, stripe_subscription_id, subscription_status)
         VALUES ('Webhook Test Org', $1, $2, 'team', $3, 'active')`,
        [email, crypto.randomBytes(20).toString('hex'), subId]
    );
    const app = express();
    app.use(webhooks);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    if (server) server.close();
    if (dbAvailable) {
        await db.query('DELETE FROM stripe_events WHERE event_id = ANY($1)', [eventIds]);
        await db.query('DELETE FROM organizations WHERE email = $1', [email]);
    }
    await db.pool.end().catch(() => {});
});

function deliver(type, object, suffix = '') {
    const id = `evt_itest_${type.replace(/\W/g, '_')}_${tag}${suffix}`;
    if (!eventIds.includes(id)) eventIds.push(id);
    return new Promise((resolve, reject) => {
        const req = http.request(`${base}/webhooks/stripe`, { method: 'POST',
            headers: { 'Content-Type': 'application/json', 'stripe-signature': 't=1,v1=x' },
        }, (res) => { res.resume(); res.on('end', () => resolve({ id, status: res.statusCode })); });
        req.on('error', reject);
        req.end(JSON.stringify({ id, type, data: { object } }));
    });
}

const claimed = async (id) => (await db.query('SELECT 1 FROM stripe_events WHERE event_id = $1', [id])).rowCount === 1;

test('a write that fails rolls the claim back, so the retry applies the event', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');

    // to_timestamp() rejects this inside the transaction, after the claim.
    retrieved = { status: 'past_due', current_period_end: 'not-a-time' };
    const first = await deliver('customer.subscription.updated', { id: subId });
    assert.strictEqual(first.status, 500);
    assert.strictEqual(await claimed(first.id), false, 'the claim must roll back with the failed write');

    retrieved = { status: 'past_due' };
    const retry = await deliver('customer.subscription.updated', { id: subId });
    assert.strictEqual(retry.status, 200);
    assert.strictEqual(await claimed(retry.id), true);
    const { rows: [org] } = await db.query('SELECT subscription_status FROM organizations WHERE email = $1', [email]);
    assert.strictEqual(org.subscription_status, 'past_due');
    retrieved = {};
});

test('a redelivered trial event sends one email', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const object = { id: subId, trial_end: 1_900_000_000 };
    assert.strictEqual((await deliver('customer.subscription.trial_will_end', object)).status, 200);
    assert.strictEqual((await deliver('customer.subscription.trial_will_end', object)).status, 200);
    await new Promise((r) => setImmediate(r));   // the email runs after the response
    assert.strictEqual(sent.filter((m) => m.to === email).length, 1);
});

test('a failed email does not undo the event: it is sent after the change is saved', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const real = mailer;
    let tried = false;
    mailer = async () => { tried = true; throw new Error('mail provider down'); };
    try {
        const { id, status } = await deliver('customer.subscription.trial_will_end', { id: subId, trial_end: 1_900_000_000 }, '_mailfail');
        assert.strictEqual(status, 200);
        assert.strictEqual(await claimed(id), true);
        await new Promise((r) => setImmediate(r));
        assert.strictEqual(tried, true, 'the email was never attempted');
    } finally {
        mailer = real;
    }
});

test('a checkout whose org vanished mid-event rolls the claim back, and the retry cancels the subscription', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const ghostOrg = crypto.randomUUID();
    const session  = { mode: 'subscription', payment_status: 'paid', subscription: `sub_ghost_${tag}`,
        customer: 'cus_ghost', metadata: { org_id: ghostOrg } };
    const cancelled = [];
    stripe.subscriptions.cancel = async (id) => { cancelled.push(id); return { id, status: 'canceled' }; };
    retrieved = { items: { data: [{ price: { id: 'price_team_test' } }] } };

    // The check before the transaction still sees the org; the write inside it does not.
    const realQuery = db.query;
    db.query = (sql, params) => /SELECT stripe_subscription_id FROM organizations/.test(sql) ? Promise.resolve({ rows: [{ stripe_subscription_id: null }], rowCount: 1 }) : realQuery.call(db, sql, params);
    let first;
    try {
        first = await deliver('checkout.session.completed', session, '_ghost');
    } finally {
        db.query = realQuery;
    }
    assert.strictEqual(first.status, 500);
    assert.strictEqual(await claimed(first.id), false, 'the claim must roll back so Stripe retries');
    assert.deepStrictEqual(cancelled, []);

    const retry = await deliver('checkout.session.completed', session, '_ghost');
    assert.strictEqual(retry.status, 200);
    assert.strictEqual(await claimed(retry.id), true);
    assert.deepStrictEqual(cancelled, [session.subscription]);
    retrieved = {};
});

test('a second checkout that lands while the first is being stored rolls back, and the retry cancels it', async (t) => {
    if (!dbAvailable) return t.skip('Postgres unavailable');
    const { rows: [{ id: orgId }] } = await db.query(
        `INSERT INTO organizations (name, email, api_key, plan) VALUES ('Race Test Org', $1, $2, 'free') RETURNING id`,
        [`webhookdb-${tag}-race@sbomix.test`, crypto.randomBytes(20).toString('hex')]
    );
    const first = `sub_first_${tag}`, second = `sub_second_${tag}`;
    const session = { mode: 'subscription', payment_status: 'paid', subscription: second,
        customer: 'cus_second', metadata: { org_id: orgId } };
    const cancelled = [];
    stripe.subscriptions.cancel = async (id) => { cancelled.push(id); return { id, status: 'canceled' }; };
    retrieved = { items: { data: [{ price: { id: 'price_team_test' } }] } };
    const realQuery = db.query;
    const stored = async () => (await realQuery.call(db, 'SELECT stripe_subscription_id FROM organizations WHERE id = $1', [orgId])).rows[0].stripe_subscription_id;
    try {
        // The first checkout's webhook commits after this one has read the org
        // (no subscription yet) and before it writes.
        let raced = false;
        db.query = async (sql, params) => {
            const r = await realQuery.call(db, sql, params);
            if (!raced && /SELECT stripe_subscription_id FROM organizations/.test(sql)) {
                raced = true;
                await realQuery.call(db, 'UPDATE organizations SET stripe_subscription_id = $1 WHERE id = $2', [first, orgId]);
            }
            return r;
        };
        const lost = await deliver('checkout.session.completed', session, '_race');
        db.query = realQuery;
        assert.strictEqual(lost.status, 500);
        assert.strictEqual(await claimed(lost.id), false, 'the claim must roll back so Stripe retries');
        assert.deepStrictEqual(cancelled, []);
        assert.strictEqual(await stored(), first, 'the second checkout overwrote the first subscription');

        const retry = await deliver('checkout.session.completed', session, '_race');
        assert.strictEqual(retry.status, 200);
        assert.strictEqual(await claimed(retry.id), true);
        assert.deepStrictEqual(cancelled, [second]);
        assert.strictEqual(await stored(), first);
    } finally {
        db.query = realQuery;
        retrieved = {};
        await db.query('DELETE FROM organizations WHERE id = $1', [orgId]);
    }
});
