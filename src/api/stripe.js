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

const PLAN_LIMITS = {
    free:       { apps: 1,        scansPerMonth: 50,       seats: 1,        retentionDays: 7   },
    trial:      { apps: 10,       scansPerMonth: 500,      seats: 1,        retentionDays: 30  },
    starter:    { apps: 10,       scansPerMonth: 500,      seats: 1,        retentionDays: 30  },
    team:       { apps: 50,       scansPerMonth: 5000,     seats: 5,        retentionDays: 180 },
    business:   { apps: 250,      scansPerMonth: 25000,    seats: 20,       retentionDays: 365 },
    enterprise: { apps: Infinity, scansPerMonth: Infinity, seats: Infinity, retentionDays: Infinity },
};

// Subscription states in which Stripe has stopped collecting payment. The
// failed-payment settings in the Stripe dashboard decide whether a subscription
// ends up canceled, unpaid or paused, so all three must drop the paid plan.
// past_due keeps access while Stripe is still retrying the card.
const LAPSED_STATUSES = new Set(['unpaid', 'canceled', 'paused', 'incomplete', 'incomplete_expired']);

// Returns the effective plan, collapsing an expired trial or a lapsed
// subscription to 'free'.
function resolveEffectivePlan(plan, trialEndsAt, subscriptionStatus) {
    if (plan === 'trial') {
        return (trialEndsAt && new Date(trialEndsAt) > new Date()) ? 'trial' : 'free';
    }
    if (LAPSED_STATUSES.has(subscriptionStatus)) return 'free';
    return plan || 'free';
}

module.exports = { stripe, priceIdToPlan, PLAN_LIMITS, resolveEffectivePlan };
