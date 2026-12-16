'use strict';

// The billing section of dashboard.js: who sees Upgrade and Manage billing, and
// the renewal terms and consent box that come before checkout.

const { test } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(path.join(__dirname, '../src/api/dashboard.js'), 'utf8').replace(/\r\n/g, '\n');
const start  = source.indexOf('const PLAN_LABELS');
const end    = source.indexOf('async function startCheckout');
assert.ok(start > 0 && end > start);

function load() {
    const els = {};
    const document = { getElementById: (id) => (els[id] ??= { style: {}, classList: { toggle() {} } }) };
    const api = new Function('document', 'apiFetch',
        `${source.slice(start, end)}; return { renderBilling, setBillingCycle, renderPlanCards };`)(document, async () => ({}));
    return { els, ...api };
}

function buttons(data) {
    const { els, renderBilling } = load();
    renderBilling(data);
    return {
        upgrade: els['billing-upgrade-btn'].style.display !== 'none',
        manage:  els['billing-manage-btn'].style.display !== 'none',
    };
}

test('every org with a subscription gets Manage billing and no second checkout', () => {
    for (const plan of ['starter', 'team', 'business']) {
        for (const status of ['active', 'trialing', 'past_due']) {
            assert.deepStrictEqual(buttons({ plan, status, has_payment_method: true }), { upgrade: false, manage: true }, `${plan} ${status}`);
        }
    }
});

test('orgs without a subscription can upgrade, including those on the sign-up trial', () => {
    assert.deepStrictEqual(buttons({ plan: 'trial', status: null, has_payment_method: false }), { upgrade: true, manage: false });
    assert.deepStrictEqual(buttons({ plan: 'free', status: null, has_payment_method: false }), { upgrade: true, manage: false });
    assert.deepStrictEqual(buttons({ plan: 'free', status: 'canceled', has_payment_method: true }), { upgrade: true, manage: true });
});

// Checkout refuses any other text, so a wording or price change needs both files.
test('the terms on every plan card are the ones the server checks', () => {
    process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';
    const { renewalTerms } = require('../src/api/routes/billing');
    for (const cycle of ['monthly', 'annual']) {
        for (const trialUsed of [false, true]) {
            const { els, renderBilling, setBillingCycle } = load();
            renderBilling({ plan: 'free', status: null, has_payment_method: trialUsed });
            setBillingCycle(cycle);
            const shown = [...els['plan-cards'].innerHTML.matchAll(/<p class="plan-terms"[^>]*>([^<]*)<\/p>/g)].map((m) => m[1]);
            const checked = ['STARTER', 'TEAM', 'BUSINESS'].map((plan) => {
                const name = `STRIPE_PRICE_${plan}_${cycle.toUpperCase()}`;
                process.env[name] = name;
                return renewalTerms(name, trialUsed);
            });
            assert.deepStrictEqual(shown, checked);
        }
    }
});

test('each plan card states the renewal terms and needs consent before its button works', () => {
    const { els, renderBilling, setBillingCycle } = load();
    renderBilling({ plan: 'trial', status: null, has_payment_method: false });
    setBillingCycle('monthly');
    let html = els['plan-cards'].innerHTML;
    assert.match(html, /Free for 14 days, then \$49 per month plus any tax\. Renews automatically every month until you cancel\./);
    assert.strictEqual(html.match(/type="checkbox" class="plan-consent"/g).length, 3);
    assert.strictEqual(html.match(/<button class="btn-sm plan-select-btn"[^>]* disabled /g).length, 3);

    renderBilling({ plan: 'free', status: 'canceled', has_payment_method: true });
    setBillingCycle('annual');
    html = els['plan-cards'].innerHTML;
    assert.match(html, /\$2,990 per year plus any tax, starting today\. Renews automatically every year/);
    assert.doesNotMatch(html, /Free for 14 days/);
});
