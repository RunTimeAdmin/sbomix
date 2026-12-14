'use strict';

// The API starts with no STRIPE_SECRET_KEY (self-hosted without billing), and
// the billing and webhook routes say billing is off instead of crashing.

const { test, before, after } = require('node:test');
const assert = require('node:assert');

delete process.env.STRIPE_SECRET_KEY;
process.env.HMAC_SECRET           = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_placeholder';

const db = require('../src/api/db');
const app = require('../src/api/app');   // threw at load before the fix
const { stripe } = require('../src/api/stripe');

let server, base;

before(async () => {
    // An org:admin key for the billing routes; no database needed.
    db.query = async (sql) => {
        if (/FROM api_keys k/.test(sql)) return { rows: [{ org_id: 'org_1', scopes: ['org:admin'], org_name: 'o' }] };
        return { rows: [] };
    };
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

test('no Stripe client is built without a key', () => {
    assert.strictEqual(stripe, null);
});

for (const path of ['/api/v1/billing/checkout', '/api/v1/billing/portal']) {
    test(`POST ${path} answers 503 without a key`, async () => {
        const r = await fetch(base + path, {
            method: 'POST',
            headers: { authorization: 'Bearer test-key', 'content-type': 'application/json' },
            body: JSON.stringify({ priceId: 'price_x' }),
        });
        assert.strictEqual(r.status, 503);
        assert.deepStrictEqual(await r.json(), { error: 'Billing not configured' });
    });
}

test('the Stripe webhook answers 500 without a key, even with a webhook secret', async () => {
    const r = await fetch(`${base}/webhooks/stripe`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'stripe-signature': 't=1,v1=x' },
        body: '{}',
    });
    assert.strictEqual(r.status, 500);
    assert.deepStrictEqual(await r.json(), { error: 'Billing not configured' });
});
