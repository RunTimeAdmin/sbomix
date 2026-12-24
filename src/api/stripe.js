'use strict';

const Stripe = require('stripe');

// Built only when a key is set. stripe 22 throws without one, and the API must
// still start without billing: the billing routes answer 503 and the webhook 500.
const stripe = process.env.STRIPE_SECRET_KEY
    ? Stripe(process.env.STRIPE_SECRET_KEY, { apiVersion: '2024-06-20' })
    : null;

// Price ID → plan name. Set each as an env var in docker-compose.
// Example: STRIPE_PRICE_TEAM_MONTHLY=price_1Abc...
function priceIdToPlan(priceId) {
    if (!priceId) return null;
    const map = {
        [process.env.STRIPE_PRICE_STARTER_MONTHLY]: 'starter',
        [process.env.STRIPE_PRICE_STARTER_ANNUAL]:  'starter',
        [process.env.STRIPE_PRICE_TEAM_MONTHLY]:    'team',
        [process.env.STRIPE_PRICE_TEAM_ANNUAL]:     'team',
        [process.env.STRIPE_PRICE_BUSINESS_MONTHLY]:'business',
        [process.env.STRIPE_PRICE_BUSINESS_ANNUAL]: 'business',
    };
    return map[priceId] || null;
}

const ENDED = new Set(['canceled', 'incomplete_expired']);

// Ends a subscription now, with no proration: no refund and no extra charge.
// One that is already gone or ended counts as done, so a retry is safe. Any
// other failure throws, and the caller must then keep the account.
async function cancelSubscriptionNow(subId, opts) {
    try {
        await stripe.subscriptions.cancel(subId, {}, opts);
    } catch (err) {
        if (err.code === 'resource_missing') return;
        const sub = await stripe.subscriptions.retrieve(subId, {}, opts);
        if (!ENDED.has(sub.status)) throw err;
    }
}

// False once a subscription has ended or Stripe no longer has it.
async function subscriptionIsLive(subId) {
    try {
        return !ENDED.has((await stripe.subscriptions.retrieve(subId)).status);
    } catch (err) {
        if (err.code === 'resource_missing') return false;
        throw err;
    }
}

// Cancels every subscription Stripe holds for an org. A first checkout makes its
// own Stripe customer, so two checkouts finished before the webhook stored one
// leave a subscription the stored id misses; checkout tags each one with org_id.
// Search can lag about a minute, so the stored id is cancelled on its own too.
// Runs inside a user's request, hence the short timeout.
async function cancelOrgSubscriptions(orgId, storedSubId) {
    const opts = { timeout: 10_000, maxNetworkRetries: 1 };
    const ids  = new Set(storedSubId ? [storedSubId] : []);
    const found = await stripe.subscriptions.search({ query: `metadata['org_id']:'${orgId}'`, limit: 100 }, opts);
    for (const s of found.data) if (!ENDED.has(s.status)) ids.add(s.id);
    for (const id of ids) await cancelSubscriptionNow(id, opts);
}

const { PLAN_LIMITS, resolveEffectivePlan } = require('./plans');

module.exports = { stripe, priceIdToPlan, cancelSubscriptionNow, cancelOrgSubscriptions, subscriptionIsLive, ENDED, PLAN_LIMITS, resolveEffectivePlan };
