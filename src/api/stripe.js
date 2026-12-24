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

// Ends a subscription now, with no proration: no refund and no extra charge.
// One that is already gone or ended counts as done, so a retry is safe. Any
// other failure throws, and the caller must then keep the account.
async function cancelSubscriptionNow(subId) {
    try {
        await stripe.subscriptions.cancel(subId);
    } catch (err) {
        if (err.code === 'resource_missing') return;
        const sub = await stripe.subscriptions.retrieve(subId);
        if (sub.status !== 'canceled' && sub.status !== 'incomplete_expired') throw err;
    }
}

const { PLAN_LIMITS, resolveEffectivePlan } = require('./plans');

module.exports = { stripe, priceIdToPlan, cancelSubscriptionNow, PLAN_LIMITS, resolveEffectivePlan };
