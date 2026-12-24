'use strict';

const express = require('express');
const db      = require('../db');
const { requireScope }         = require('../middleware/auth');
const { stripe, priceIdToPlan, ENDED, cancelSubscriptionNow, PLAN_LIMITS, resolveEffectivePlan } = require('../stripe');

const router = express.Router();

// Dollars per period, as the dashboard shows them.
const PRICES = {
    starter:  { month: '$49',  year: '$490' },
    team:     { month: '$99',  year: '$990' },
    business: { month: '$299', year: '$2,990' },
};

// The terms the dashboard puts next to the checkout button (renewalTerms in
// dashboard.js; tests/dashboardBilling.test.js keeps the two the same).
function renewalTerms(priceId, trialUsed) {
    const plan   = priceIdToPlan(priceId);
    const period = priceId === process.env[`STRIPE_PRICE_${plan.toUpperCase()}_ANNUAL`] ? 'year' : 'month';
    const price  = PRICES[plan][period];
    const charge = trialUsed ? `${price} per ${period} plus any tax, starting today` : `Free for 14 days, then ${price} per ${period} plus any tax`;
    return `${charge}. Renews automatically every ${period} until you cancel. Cancel any time under Manage billing.`;
}

router.get('/api/v1/billing', requireScope('org:admin'), async (req, res) => {
    try {
        const { rows } = await db.query(
            `SELECT plan, subscription_status, current_period_end, stripe_customer_id, trial_ends_at
             FROM organizations WHERE id = $1`,
            [req.org.id]
        );
        const org          = rows[0];
        const effectivePlan = resolveEffectivePlan(org.plan, org.trial_ends_at, org.subscription_status);
        res.json({
            plan:               org.plan || 'free',
            effective_plan:     effectivePlan,
            trial_ends_at:      org.trial_ends_at || null,
            status:             org.subscription_status || null,
            current_period_end: org.current_period_end || null,
            has_payment_method: !!org.stripe_customer_id,
            limits:             PLAN_LIMITS[effectivePlan] || PLAN_LIMITS.free,
        });
    } catch (err) {
        console.error('[billing/get]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/billing/prices', (_req, res) => {
    res.json({
        starter_monthly:  process.env.STRIPE_PRICE_STARTER_MONTHLY  || null,
        starter_annual:   process.env.STRIPE_PRICE_STARTER_ANNUAL   || null,
        team_monthly:     process.env.STRIPE_PRICE_TEAM_MONTHLY     || null,
        team_annual:      process.env.STRIPE_PRICE_TEAM_ANNUAL      || null,
        business_monthly: process.env.STRIPE_PRICE_BUSINESS_MONTHLY || null,
        business_annual:  process.env.STRIPE_PRICE_BUSINESS_ANNUAL  || null,
    });
});

router.post('/api/v1/billing/checkout', requireScope('org:admin'), async (req, res) => {
    if (!process.env.STRIPE_SECRET_KEY) {
        return res.status(503).json({ error: 'Billing not configured' });
    }

    const { priceId } = req.body;
    if (!priceId || typeof priceId !== 'string') {
        return res.status(400).json({ error: 'priceId is required' });
    }
    if (!priceIdToPlan(priceId)) {
        return res.status(400).json({ error: 'Unknown price ID' });
    }

    try {
        const { rows } = await db.query(
            `SELECT email, stripe_customer_id, stripe_subscription_id FROM organizations WHERE id = $1`,
            [req.org.id]
        );
        const org    = rows[0];
        // Checkout would add a second subscription and leave the first one charging.
        if (org.stripe_subscription_id) {
            return res.status(409).json({ error: 'You already have a subscription. Open Manage billing to switch plans or cancel.' });
        }
        const terms = renewalTerms(priceId, !!org.stripe_customer_id);
        if (req.body.agreed_terms !== terms) {
            return res.status(400).json({ error: 'Agree to the automatic renewal terms first. If you did, reload the page and try again: the terms have changed.' });
        }
        const appUrl = process.env.APP_URL || 'https://api.sbomix.com';

        // A returning customer is charged at once, so a second checkout paid before
        // the first one's subscription is stored would charge twice. Open checkouts
        // are closed first; one paid before that, or one not stored yet (a bank debit
        // still settling, or a late webhook), shows up among the customer's
        // subscriptions. An incomplete one only counts while its first payment is
        // processing: one whose payment was declined or abandoned has charged
        // nothing, and is cleared below. (A first checkout starts a trial, and the
        // webhook cancels a second one before it charges anything.)
        if (org.stripe_customer_id) {
            const open = await stripe.checkout.sessions.list({ customer: org.stripe_customer_id, status: 'open', limit: 100 });
            for (const s of open.data) await stripe.checkout.sessions.expire(s.id);
            const subs = await stripe.subscriptions.list({
                customer: org.stripe_customer_id, status: 'all', limit: 100, expand: ['data.latest_invoice.payment_intent'],
            });
            // An incomplete one counts as live while its first payment is processing,
            // or once it has gone through (the subscription can lag the invoice).
            const billing = (s) => !ENDED.has(s.status) && (s.status !== 'incomplete'
                || ['processing', 'succeeded'].includes(s.latest_invoice?.payment_intent?.status)
                || s.latest_invoice?.status === 'paid');
            if (subs.data.some(billing)) {
                return res.status(409).json({ error: 'You already have a subscription, or one is still being set up. Open Manage billing to see it.' });
            }
            // Expiring a checkout ends its incomplete subscription. One left over
            // anyway could still be paid later through its invoice, outside Checkout,
            // and become a second subscription nothing records, so it is ended here.
            // Cancelling would void the invoice too, but voiding it first fails if it
            // has just been paid, before a paid subscription is cancelled.
            // An invoice in any other state is left alone, and so is its subscription.
            for (const s of subs.data) {
                if (s.status !== 'incomplete') continue;
                const inv = s.latest_invoice;
                if (inv && ['open', 'uncollectible'].includes(inv.status)) await voidPayableInvoice(inv.id, s.id);
                else if (inv && inv.status !== 'void') continue;
                await cancelSubscriptionNow(s.id);
            }
        }

        const session = await stripe.checkout.sessions.create({
            ...(org.stripe_customer_id
                ? { customer: org.stripe_customer_id }
                : { customer_email: org.email || undefined }),
            mode: 'subscription',
            line_items: [{ price: priceId, quantity: 1 }],
            subscription_data: {
                // One Stripe trial per org: an org that has checked out before
                // has a customer id, and cancelling and re-subscribing must not
                // start another free 14 days.
                ...(org.stripe_customer_id ? {} : { trial_period_days: 14 }),
                // Proof of consent to the automatic renewal, kept on the subscription.
                metadata: { org_id: req.org.id, renewal_terms: terms, renewal_agreed_at: new Date().toISOString() },
            },
            metadata:    { org_id: req.org.id },
            success_url: `${appUrl}/dashboard?upgraded=1`,
            cancel_url:  `${appUrl}/pricing`,
            allow_promotion_codes: true,
        });

        res.json({ url: session.url });
    } catch (err) {
        console.error('[billing/checkout]', err.message);
        res.status(500).json({ error: 'Failed to create checkout session' });
    }
});

// Voids an invoice that can still be paid. One Stripe already voided counts as
// done; any other failure throws, so the caller opens no checkout.
async function voidPayableInvoice(invoiceId, subId) {
    try {
        await stripe.invoices.voidInvoice(invoiceId);
    } catch (err) {
        const { status } = await stripe.invoices.retrieve(invoiceId);
        if (status === 'void') return;
        if (status === 'paid') console.error(`[billing/checkout] invoice ${invoiceId} was paid while being voided: subscription ${subId} is live but not stored`);
        throw err;
    }
}

router.post('/api/v1/billing/portal', requireScope('org:admin'), async (req, res) => {
    if (!process.env.STRIPE_SECRET_KEY) {
        return res.status(503).json({ error: 'Billing not configured' });
    }

    try {
        const { rows } = await db.query(
            `SELECT stripe_customer_id FROM organizations WHERE id = $1`,
            [req.org.id]
        );
        const customerId = rows[0]?.stripe_customer_id;
        if (!customerId) {
            return res.status(400).json({ error: 'No billing account found' });
        }

        const appUrl  = process.env.APP_URL || 'https://api.sbomix.com';
        const session = await stripe.billingPortal.sessions.create({
            customer:   customerId,
            return_url: `${appUrl}/dashboard`,
        });
        res.json({ url: session.url });
    } catch (err) {
        console.error('[billing/portal]', err.message);
        res.status(500).json({ error: 'Failed to create portal session' });
    }
});

module.exports = router;
module.exports.renewalTerms = renewalTerms;
