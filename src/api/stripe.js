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

const { PLAN_LIMITS, resolveEffectivePlan } = require('./plans');

module.exports = { stripe, priceIdToPlan, PLAN_LIMITS, resolveEffectivePlan };
