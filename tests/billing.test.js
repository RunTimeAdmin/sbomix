'use strict';

// Plan resolution for lapsed subscriptions, and one Stripe trial per org.
// db.query and the Stripe client are stubbed, so no database or Stripe account is needed.

const { test, before, after } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET               = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY         = 'sk_test_placeholder';   // never used: the client is stubbed below
process.env.STRIPE_PRICE_TEAM_MONTHLY = 'price_team_test';

const db = require('../src/api/db');
const { stripe, resolveEffectivePlan } = require('../src/api/stripe');
const express = require('../src/api/node_modules/express');
const billing = require('../src/api/routes/billing');

let server, base, org, sessions, openSessions = [], listed = [], expired = [], customerSubs = [], subLists = [], expiredAtSubList = [];
let stripeCalls = [], invoiceNow = 'void';   // invoiceNow: what retrieving an invoice reports after a failed void

const terms = () => billing.renewalTerms('price_team_test', !!org.stripe_customer_id);

before(async () => {
    db.query = async (sql) => {
        if (/FROM api_keys k/.test(sql)) return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'o' }] };
        if (/SELECT email, stripe_customer_id/.test(sql)) return { rows: [org] };
        return { rows: [] };
    };
    stripe.checkout.sessions.create = async (params) => { sessions.push(params); return { url: 'https://checkout.test/s' }; };
    stripe.checkout.sessions.list   = async (params) => { listed.push(params); return { data: openSessions }; };
    stripe.checkout.sessions.expire = async (id) => { expired.push(id); return { id, status: 'expired' }; };
    stripe.subscriptions.list = async (params) => { subLists.push(params); expiredAtSubList.push(expired.length); return { data: customerSubs }; };
    stripe.subscriptions.cancel = async (id) => { stripeCalls.push(['cancel', id]); return { id, status: 'canceled' }; };
    stripe.invoices.voidInvoice = async (id) => { stripeCalls.push(['void', id]); return { id, status: 'void' }; };
    stripe.invoices.retrieve    = async (id) => ({ id, status: invoiceNow });

    const app = express();
    app.use(express.json());
    app.use(billing);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

test('lapsed subscriptions drop to free; past_due keeps the plan while Stripe retries', () => {
    for (const s of ['unpaid', 'canceled', 'paused', 'incomplete', 'incomplete_expired']) {
        assert.strictEqual(resolveEffectivePlan('team', null, s), 'free', s);
    }
    for (const s of ['active', 'trialing', 'past_due', null, undefined]) {
        assert.strictEqual(resolveEffectivePlan('team', null, s), 'team', String(s));
    }
    assert.strictEqual(resolveEffectivePlan('trial', new Date(Date.now() + 86_400_000), null), 'trial');
    assert.strictEqual(resolveEffectivePlan('trial', new Date(Date.now() - 86_400_000), null), 'free');
});

async function checkout() {
    sessions = [];
    const r = await fetch(`${base}/api/v1/billing/checkout`, {
        method: 'POST',
        headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
        body: JSON.stringify({ priceId: 'price_team_test', agreed_terms: terms() }),
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(sessions.length, 1);
    return sessions[0].subscription_data;
}

test('first checkout gets the 14-day trial', async () => {
    org = { email: 'o@example.com', stripe_customer_id: null };
    assert.strictEqual((await checkout()).trial_period_days, 14);
});

test('an org that has checked out before gets no second trial', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    const sub = await checkout();
    assert.strictEqual(sub.trial_period_days, undefined);
    assert.strictEqual(sub.metadata.org_id, 'org_1');
});

test('a returning customer\'s other open checkouts are expired before a new one opens', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    openSessions = [{ id: 'cs_tab1' }, { id: 'cs_tab2' }];
    listed = []; expired = []; expiredAtSubList = [];
    await checkout();
    assert.deepStrictEqual(listed, [{ customer: 'cus_returning', status: 'open', limit: 100 }]);
    assert.deepStrictEqual(expired, ['cs_tab1', 'cs_tab2']);
    assert.deepStrictEqual(expiredAtSubList, [2], 'subscriptions are listed after the open checkouts are closed');
    openSessions = [];
});

test('a first checkout has no Stripe customer yet, so there is nothing to expire or look up', async () => {
    org = { email: 'o@example.com', stripe_customer_id: null };
    listed = []; expired = []; subLists = [];
    await checkout();
    assert.deepStrictEqual(listed, []);
    assert.deepStrictEqual(subLists, []);
});

test('a returning customer with a paid checkout not stored yet cannot start another', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    const processing = { payment_intent: { status: 'processing' } };
    for (const [status, latest_invoice] of [['active'], ['trialing'], ['past_due'], ['incomplete', processing]]) {
        customerSubs = [{ id: 'sub_old', status: 'canceled' }, { id: 'sub_settling', status, latest_invoice }];
        sessions = []; subLists = [];
        const r = await fetch(`${base}/api/v1/billing/checkout`, {
            method: 'POST',
            headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
            body: JSON.stringify({ priceId: 'price_team_test', agreed_terms: terms() }),
        });
        assert.strictEqual(r.status, 409, status);
        assert.match((await r.json()).error, /still being set up/);
        assert.deepStrictEqual(subLists, [{ customer: 'cus_returning', status: 'all', limit: 100, expand: ['data.latest_invoice.payment_intent'] }]);
        assert.strictEqual(sessions.length, 0, status);
    }
    customerSubs = [];
});

const declined = (id, status = 'open') => ({ id, status, payment_intent: { status: 'requires_payment_method' } });

test('ended subscriptions, and an incomplete one whose payment failed, do not block a returning customer', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [
        { id: 'sub_a', status: 'canceled' },
        { id: 'sub_b', status: 'incomplete_expired' },
        { id: 'sub_c', status: 'incomplete', latest_invoice: declined('in_c') },
        { id: 'sub_d', status: 'incomplete', latest_invoice: null },
        { id: 'sub_e', status: 'incomplete', latest_invoice: { id: 'in_e', status: 'open', payment_intent: { status: 'requires_action' } } },
    ];
    stripeCalls = [];
    await checkout();
    // Each leftover incomplete subscription has its open invoice voided first, so
    // it can't be paid later outside Checkout, and is then cancelled.
    assert.deepStrictEqual(stripeCalls, [
        ['void', 'in_c'], ['cancel', 'sub_c'], ['cancel', 'sub_d'], ['void', 'in_e'], ['cancel', 'sub_e'],
    ]);
    customerSubs = [];
});

test('an incomplete subscription whose first invoice has been paid counts as live', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    for (const latest_invoice of [
        { id: 'in_p', status: 'paid', payment_intent: { status: 'succeeded' } },
        { id: 'in_p', status: 'open', payment_intent: { status: 'succeeded' } },
        { id: 'in_p', status: 'paid', payment_intent: null },
    ]) {
        customerSubs = [{ id: 'sub_paid', status: 'incomplete', latest_invoice }];
        stripeCalls = [];
        assert.strictEqual(await checkoutStatus(), 409, JSON.stringify(latest_invoice));
        assert.deepStrictEqual(stripeCalls, [], 'a paid subscription must not be voided or cancelled');
    }
    customerSubs = [];
});

test('an uncollectible invoice is voided too, and one in a state this code does not expect is left alone', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [
        { id: 'sub_u', status: 'incomplete', latest_invoice: declined('in_u', 'uncollectible') },
        { id: 'sub_d', status: 'incomplete', latest_invoice: declined('in_d', 'draft') },
    ];
    stripeCalls = [];
    await checkout();
    assert.deepStrictEqual(stripeCalls, [['void', 'in_u'], ['cancel', 'sub_u']]);
    customerSubs = [];
});

test('an invoice that is no longer open is not voided again', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [{ id: 'sub_c', status: 'incomplete', latest_invoice: declined('in_c', 'void') }];
    stripeCalls = [];
    await checkout();
    assert.deepStrictEqual(stripeCalls, [['cancel', 'sub_c']]);
    customerSubs = [];
});

async function checkoutStatus() {
    sessions = [];
    const r = await fetch(`${base}/api/v1/billing/checkout`, {
        method: 'POST',
        headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
        body: JSON.stringify({ priceId: 'price_team_test', agreed_terms: terms() }),
    });
    return r.status;
}

test('a void that fails because Stripe already voided the invoice still opens the checkout', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [{ id: 'sub_c', status: 'incomplete', latest_invoice: declined('in_c') }];
    const realVoid = stripe.invoices.voidInvoice;
    stripe.invoices.voidInvoice = async () => { throw Object.assign(new Error('invoice is not open'), { code: 'invoice_not_editable' }); };
    invoiceNow = 'void';
    stripeCalls = [];
    try {
        assert.strictEqual(await checkoutStatus(), 200);
        assert.deepStrictEqual(stripeCalls, [['cancel', 'sub_c']]);
        assert.strictEqual(sessions.length, 1);
    } finally {
        stripe.invoices.voidInvoice = realVoid;
        customerSubs = [];
    }
});

test('an invoice paid meanwhile, or a cancel that fails, opens no checkout and cancels nothing paid', async (t) => {
    const errors = t.mock.method(console, 'error', () => {});
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [{ id: 'sub_c', status: 'incomplete', latest_invoice: declined('in_c') }];
    const realVoid = stripe.invoices.voidInvoice, realCancel = stripe.subscriptions.cancel, realRetrieve = stripe.subscriptions.retrieve;
    try {
        stripe.invoices.voidInvoice = async () => { throw Object.assign(new Error('invoice is not open'), { code: 'invoice_not_editable' }); };
        invoiceNow = 'paid';
        stripeCalls = [];
        assert.strictEqual(await checkoutStatus(), 500);
        assert.deepStrictEqual(stripeCalls, [], 'a subscription whose invoice was just paid must not be cancelled');
        assert.strictEqual(sessions.length, 0);
        assert.ok(errors.mock.calls.some((c) => /invoice in_c was paid while being voided: subscription sub_c is live but not stored/.test(c.arguments[0])));

        stripe.invoices.voidInvoice = realVoid;
        stripe.subscriptions.cancel = async () => { throw Object.assign(new Error('stripe down'), { code: 'api_connection_error' }); };
        stripe.subscriptions.retrieve = async (id) => ({ id, status: 'incomplete' });
        assert.strictEqual(await checkoutStatus(), 500);
        assert.strictEqual(sessions.length, 0);
    } finally {
        stripe.invoices.voidInvoice = realVoid;
        stripe.subscriptions.cancel = realCancel;
        stripe.subscriptions.retrieve = realRetrieve;
        invoiceNow = 'void';
        customerSubs = [];
    }
});

test('with a live subscription, nothing is voided or cancelled', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    customerSubs = [{ id: 'sub_live', status: 'active' }, { id: 'sub_c', status: 'incomplete', latest_invoice: declined('in_c') }];
    stripeCalls = [];
    assert.strictEqual(await checkoutStatus(), 409);
    assert.deepStrictEqual(stripeCalls, []);
    customerSubs = [];
});

test('if an open checkout cannot be expired, no new one is opened', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    openSessions = [{ id: 'cs_just_paid' }];
    const realExpire = stripe.checkout.sessions.expire;
    stripe.checkout.sessions.expire = async () => { throw Object.assign(new Error('session is not open'), { code: 'checkout_session_not_open' }); };
    sessions = [];
    try {
        const r = await fetch(`${base}/api/v1/billing/checkout`, {
            method: 'POST',
            headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
            body: JSON.stringify({ priceId: 'price_team_test', agreed_terms: terms() }),
        });
        assert.strictEqual(r.status, 500);
        assert.strictEqual(sessions.length, 0);
    } finally {
        stripe.checkout.sessions.expire = realExpire;
        openSessions = [];
    }
});

test('the terms agreed to and the time are kept on the subscription', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    const { metadata } = await checkout();
    assert.strictEqual(metadata.renewal_terms, '$99 per month plus any tax, starting today. Renews automatically every month until you cancel. Cancel any time under Manage billing.');
    assert.ok(Math.abs(Date.now() - Date.parse(metadata.renewal_agreed_at)) < 60_000);
});

test('no checkout without agreeing to the terms that apply', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_returning' };
    const trialTerms = billing.renewalTerms('price_team_test', false);   // not this org's: its trial is used
    for (const agreed_terms of [undefined, '', true, trialTerms]) {
        sessions = [];
        const r = await fetch(`${base}/api/v1/billing/checkout`, {
            method: 'POST',
            headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
            body: JSON.stringify({ priceId: 'price_team_test', agreed_terms }),
        });
        assert.strictEqual(r.status, 400, String(agreed_terms));
        assert.match((await r.json()).error, /Agree to the automatic renewal terms/);
        assert.strictEqual(sessions.length, 0);
    }
});

test('an org with a subscription cannot start a second one', async () => {
    org = { email: 'o@example.com', stripe_customer_id: 'cus_1', stripe_subscription_id: 'sub_1' };
    sessions = [];
    const r = await fetch(`${base}/api/v1/billing/checkout`, {
        method: 'POST',
        headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
        body: JSON.stringify({ priceId: 'price_team_test' }),
    });
    assert.strictEqual(r.status, 409);
    assert.match((await r.json()).error, /already have a subscription/);
    assert.strictEqual(sessions.length, 0);
});
