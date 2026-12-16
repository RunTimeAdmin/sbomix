'use strict';

// Stripe checkout webhook: the plan changes only once payment has settled.
// db.query and the Stripe client are stubbed, so no database or Stripe account is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');

process.env.STRIPE_SECRET_KEY     = 'sk_test_placeholder';   // never used: the client is stubbed below
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test';

const db = require('../src/api/db');
const { stripe } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const emailService = require('../src/api/services/emailService');
const sentEmails = [];
emailService.sendEmail = async (msg) => { sentEmails.push(msg); };   // before webhooks destructures it
const webhooks = require('../src/api/routes/webhooks');

let server, base, queries;

before(async () => {
    stripe.webhooks.constructEvent = (body) => JSON.parse(body.toString());
    stripe.subscriptions.retrieve  = async (id) => ({
        id, status: 'active', current_period_end: 1_900_000_000,
        items: { data: [{ price: { id: 'price_x' } }] },
    });
    db.query = async (sql, params) => { queries.push({ sql, params }); return { rows: [] }; };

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
    const body = JSON.stringify({ type, data: { object: {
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
    db.query = async () => ({ rows: [{ name: '<img src=x onerror=alert(1)>', email: 'o@example.com', plan: 'team' }] });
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
