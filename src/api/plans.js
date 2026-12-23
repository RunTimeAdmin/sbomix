'use strict';

// Plan limits and plan resolution. Kept apart from stripe.js so the scan worker,
// which has no Stripe key, can enforce limits without building a Stripe client.

// seats is 1 everywhere: an org is a single sign-in until multi-user orgs ship.
const PLAN_LIMITS = {
    free:       { apps: 1,        scansPerMonth: 50,       seats: 1,        retentionDays: 7   },
    trial:      { apps: 10,       scansPerMonth: 500,      seats: 1,        retentionDays: 30  },
    starter:    { apps: 10,       scansPerMonth: 500,      seats: 1,        retentionDays: 30  },
    team:       { apps: 50,       scansPerMonth: 5000,     seats: 1,        retentionDays: 180 },
    business:   { apps: 250,      scansPerMonth: 25000,    seats: 1,        retentionDays: 365 },
    enterprise: { apps: Infinity, scansPerMonth: Infinity, seats: 1,        retentionDays: Infinity },
};

// Subscription states in which Stripe has stopped collecting payment. The
// failed-payment settings in the Stripe dashboard decide whether a subscription
// ends up canceled, unpaid or paused, so all three must drop the paid plan.
// past_due keeps access while Stripe is still retrying the card.
const LAPSED_STATUSES = new Set(['unpaid', 'canceled', 'paused', 'incomplete', 'incomplete_expired']);

// Returns the effective plan, collapsing an expired trial or a lapsed
// subscription to 'free'.
function resolveEffectivePlan(plan, trialEndsAt, subscriptionStatus, now = new Date()) {
    if (plan === 'trial') {
        return (trialEndsAt && new Date(trialEndsAt) > now) ? 'trial' : 'free';
    }
    if (LAPSED_STATUSES.has(subscriptionStatus)) return 'free';
    return plan || 'free';
}

module.exports = { PLAN_LIMITS, resolveEffectivePlan };
