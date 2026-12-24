'use strict';

const express = require('express');
const db      = require('../db');
const { stripe, priceIdToPlan, cancelSubscriptionNow, subscriptionIsLive, ENDED } = require('../stripe');
const { sendEmail, esc } = require('../services/emailService');

const router = express.Router();

// Links in emails must point at this deployment, not the hosted service.
const APP_URL = process.env.APP_URL || 'https://api.sbomix.com';

router.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
    const sig    = req.headers['stripe-signature'];
    const secret = process.env.STRIPE_WEBHOOK_SECRET;

    if (!secret) return res.status(500).json({ error: 'Webhook secret not configured' });
    if (!stripe) return res.status(500).json({ error: 'Billing not configured' });

    let event;
    try {
        event = stripe.webhooks.constructEvent(req.body, sig, secret);
    } catch (err) {
        console.error('[stripe/webhook] signature failed:', err.message);
        return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    // Stripe reads happen before the transaction opens, so a slow Stripe never
    // holds a pooled connection: the transaction is only the claim and the writes.
    let prepared;
    try {
        // A redelivery of an event already applied needs no Stripe read (which
        // could fail and earn a 500 for work that is done). The claim below
        // still decides; this only saves the call.
        const seen = await db.query('SELECT 1 FROM stripe_events WHERE event_id = $1', [event.id]);
        if (seen.rowCount) {
            console.log(`[stripe] ${event.type} ${event.id} already handled, skipped`);
            return res.json({ received: true });
        }
        prepared = await prepareEvent(event);
    } catch (err) {
        console.error('[stripe/webhook] handler error:', err.message);
        return res.status(500).json({ error: 'Handler error' });
    }

    let duplicate = false;
    let followUp  = null;
    try {
        await db.tx(async (client) => {
            if (!(await claimStripeEvent(client, event))) { duplicate = true; return; }
            followUp = await applyEvent(event, prepared, (sql, params) => client.query(sql, params));
        });
    } catch (err) {
        console.error('[stripe/webhook] handler error:', err.message);
        return res.status(500).json({ error: 'Handler error' });
    }

    if (duplicate) console.log(`[stripe] ${event.type} ${event.id} already handled, skipped`);
    res.json({ received: true });

    // After COMMIT and after answering Stripe, so the email goes out at most once.
    if (followUp) followUp().catch((err) => console.error('[stripe/webhook] follow-up failed:', err.message));
});

// Stripe delivers each event at least once. The claim sits in the transaction
// that applies the event: if a write fails or the process dies, the claim rolls
// back with it and Stripe's retry runs the event again; a concurrent redelivery
// waits on the claim row and is skipped once the first commits. So database
// effects apply once per event, and the follow-up email (sent after COMMIT) at
// most once. To re-apply an event by hand (Resend in the Stripe dashboard),
// delete its row from stripe_events first.
// shortcut: stripe_events grows one row per event; prune rows older than 30 days if the table ever matters.
async function claimStripeEvent(client, event) {
    const { rowCount } = await client.query(
        `INSERT INTO stripe_events (event_id, event_type) VALUES ($1, $2)
         ON CONFLICT (event_id) DO NOTHING`,
        [event.id, event.type]
    );
    return rowCount === 1;
}

// Invoice events carry the subscription id at inv.subscription up to API version
// 2025-02-24 and at inv.parent.subscription_details.subscription from 2025-03-31.
// The payload follows the webhook endpoint's version, not the client's pin.
function invoiceSubscriptionId(inv) {
    return inv.subscription || inv.parent?.subscription_details?.subscription || null;
}

function checkoutIsPaid(session) {
    // A delayed payment method (bank debit) completes checkout before the money
    // settles; Stripe then sends async_payment_succeeded. A trial is 'no_payment_required'.
    return session.payment_status === 'paid' || session.payment_status === 'no_payment_required';
}

// The Stripe reads an event needs, done before the transaction. Handlers that set
// status write the subscription as Stripe has it now, so an older event delivered
// late does not overwrite newer state. (Two different events for one subscription
// handled at the same instant can still commit in either order; the next event
// corrects it.)
async function prepareEvent(event) {
    const obj = event.data.object;
    switch (event.type) {
        case 'checkout.session.completed':
        case 'checkout.session.async_payment_succeeded': {
            if (obj.mode !== 'subscription' || !obj.subscription || !checkoutIsPaid(obj)) return {};
            const sub   = await stripe.subscriptions.retrieve(obj.subscription);
            // Ended already (cancelled before this event, or by an earlier try of it):
            // storing it would leave the org on a dead subscription that blocks checkout.
            if (ENDED.has(sub.status)) return { subEnded: true };
            const ours  = !!priceIdToPlan(sub.items.data[0]?.price?.id);
            const orgId = obj.metadata?.org_id;
            if (!orgId) return { sub };
            const org = await db.query('SELECT stripe_subscription_id FROM organizations WHERE id = $1', [orgId]);
            // The account can be deleted after paying and before this event. Its new
            // subscription would then bill an account that no longer exists, so cancel
            // it here: if Stripe fails, the 500 brings a retry. Only a checkout with our
            // org_id and one of our prices is touched.
            if (!org.rowCount) {
                if (!ours) return { orgGone: true, notOurs: true };
                await cancelSubscriptionNow(sub.id);
                return { orgGone: true };
            }
            // A second checkout, opened before the first one's subscription was stored,
            // makes a second subscription. The org keeps the one it has and this one is
            // cancelled. A first checkout is still in its trial, so nothing was charged.
            const stored = org.rows[0]?.stripe_subscription_id ?? null;
            if (stored && stored !== sub.id && await subscriptionIsLive(stored)) {
                if (!ours) return { keptSub: stored, notOurs: true };
                await cancelSubscriptionNow(sub.id);
                return { keptSub: stored, trialing: sub.status === 'trialing' };
            }
            return { sub, stored };
        }
        case 'customer.subscription.updated':
            return { sub: await stripe.subscriptions.retrieve(obj.id) };
        case 'invoice.payment_succeeded':
        case 'invoice.payment_failed':
            return invoiceSubscriptionId(obj) ? { sub: await stripe.subscriptions.retrieve(invoiceSubscriptionId(obj)) } : {};
        default:
            return {};
    }
}

// Database writes for an event, inside the claim's transaction. Returns a
// follow-up to run after COMMIT (the trial email), or null.
async function applyEvent(event, prepared, q) {
    switch (event.type) {

        case 'checkout.session.completed':
        case 'checkout.session.async_payment_succeeded': {
            const session = event.data.object;
            if (session.mode !== 'subscription') break;
            if (!checkoutIsPaid(session)) {
                console.log(`[stripe] ${event.type} org=${session.metadata?.org_id} payment_status=${session.payment_status}, plan not changed`);
                break;
            }
            const orgId  = session.metadata?.org_id;
            const subId  = session.subscription;
            const custId = session.customer;
            if (!orgId || !subId) break;
            if (prepared.orgGone) {
                console.error(prepared.notOurs
                    ? `[stripe] ${event.type} org=${orgId} not found and the price is not one of ours: subscription ${subId} left alone`
                    : `[stripe] ${event.type} org=${orgId} was deleted: subscription ${subId} cancelled. If it took a payment, refund it by hand.`);
                break;
            }
            if (prepared.subEnded) {
                console.error(`[stripe] ${event.type} org=${orgId}: subscription ${subId} had already ended, not stored. If it took a payment, check whether to refund it.`);
                break;
            }
            if (prepared.keptSub) {
                const head = `[stripe] ${event.type} org=${orgId} already has subscription ${prepared.keptSub}:`;
                if (prepared.notOurs) console.error(`${head} ${subId} is not for one of our prices, left alone`);
                else if (prepared.trialing) console.log(`${head} second subscription ${subId} cancelled in its trial, nothing charged`);
                else console.error(`${head} second subscription ${subId} cancelled. If it took a payment, refund it by hand.`);
                break;
            }

            const sub  = prepared.sub;
            const plan = priceIdToPlan(sub.items.data[0]?.price?.id) || 'starter';

            const updated = await q(
                `UPDATE organizations
                 SET plan = $1, stripe_customer_id = $2, stripe_subscription_id = $3,
                     subscription_status = $4, current_period_end = to_timestamp($5)
                 WHERE id = $6 AND (stripe_subscription_id IS NOT DISTINCT FROM $7 OR stripe_subscription_id = $3)`,
                [plan, custId, subId, sub.status, sub.current_period_end, orgId, prepared.stored]
            );
            // Since the check before the transaction, the org was deleted or another
            // checkout stored its subscription: roll back, and the retry cancels this one.
            if (!updated.rowCount) throw new Error(`org ${orgId} not found or its subscription changed for ${event.type}`);
            console.log(`[stripe] ${event.type} org=${orgId} plan=${plan}`);
            break;
        }

        case 'customer.subscription.updated': {
            const sub  = prepared.sub;
            const plan = priceIdToPlan(sub.items.data[0]?.price?.id);
            const { rows } = await q(
                `SELECT id FROM organizations WHERE stripe_subscription_id = $1`, [sub.id]
            );
            if (!rows.length) break;
            await q(
                `UPDATE organizations
                 SET plan = COALESCE($1, plan), subscription_status = $2,
                     current_period_end = to_timestamp($3)
                 WHERE stripe_subscription_id = $4`,
                [plan, sub.status, sub.current_period_end, sub.id]
            );
            console.log(`[stripe] subscription.updated sub=${sub.id} plan=${plan} status=${sub.status}`);
            break;
        }

        case 'customer.subscription.deleted': {
            const sub = event.data.object;
            await q(
                `UPDATE organizations
                 SET plan = 'free', subscription_status = 'canceled',
                     stripe_subscription_id = NULL, current_period_end = NULL
                 WHERE stripe_subscription_id = $1`,
                [sub.id]
            );
            console.log(`[stripe] subscription.deleted sub=${sub.id}`);
            break;
        }

        case 'customer.subscription.trial_will_end': {
            const sub = event.data.object;
            const { rows } = await q(
                `SELECT name, email, plan FROM organizations WHERE stripe_subscription_id = $1`,
                [sub.id]
            );
            if (!rows.length || !rows[0].email) break;
            const { name, email, plan } = rows[0];
            const endsAt = sub.trial_end
                ? new Date(sub.trial_end * 1000).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' })
                : 'in 3 days';
            const price  = sub.items?.data?.[0]?.price;
            const charge = price?.unit_amount && price.recurring
                ? `$${(price.unit_amount / 100).toLocaleString('en-US')} per ${price.recurring.interval} plus any tax`
                : 'the price of your plan';
            return () => sendEmail({
                to: email,
                subject: 'Your SBOMix trial ends in 3 days',
                html: `
<!DOCTYPE html><html><body style="background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:40px;max-width:560px;margin:0 auto">
<h1 style="font-size:22px;font-weight:700;margin-bottom:6px">Your <span style="color:#3fb950">SBOMix</span> trial ends ${endsAt}</h1>
<p style="color:#8b949e;margin-bottom:24px">Hi <strong style="color:#e6edf3">${esc(name)}</strong> — your ${plan || 'trial'} plan trial is wrapping up. Keep your central dashboard, CVE blast-radius search, and SBOM history by confirming your plan.</p>
<a href="${APP_URL}/dashboard" style="display:inline-block;background:#238636;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;font-size:15px;margin-bottom:24px">Manage billing &rarr;</a>
<p style="color:#8b949e;font-size:13px">If you do nothing, your card is charged ${charge} when the trial ends, and your plan renews automatically until you cancel. To cancel, open Manage billing before the trial ends. Questions? Just reply to this email.</p>
</body></html>`,
            }).then(() => console.log(`[stripe] trial_will_end sub=${sub.id} org=${name} ends=${endsAt}`));
        }

        case 'invoice.payment_succeeded':
        case 'invoice.payment_failed': {
            if (!invoiceSubscriptionId(event.data.object)) break;
            const sub = prepared.sub;   // Stripe's status now, not one this event implies
            await q(
                `UPDATE organizations SET subscription_status = $1
                 WHERE stripe_subscription_id = $2`,
                [sub.status, sub.id]
            );
            if (event.type === 'invoice.payment_failed') {
                console.log(`[stripe] payment_failed sub=${sub.id} status=${sub.status}`);
            }
            break;
        }
    }
    return null;
}

module.exports = router;
module.exports.claimStripeEvent = claimStripeEvent;
