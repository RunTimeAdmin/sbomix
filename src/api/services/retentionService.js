'use strict';

// Deletes SBOMs that are past the org's plan history window (retentionDays,
// shown as History on the pricing page). The scan worker runs it once a day.

const { PLAN_LIMITS, resolveEffectivePlan } = require('../plans');

// Days of history the org's current plan keeps, or null when nothing expires.
// An expired trial or a lapsed subscription gets the free window; past_due keeps
// the paid one while Stripe retries the card.
function retentionDaysFor(org, now = new Date()) {
    const plan = resolveEffectivePlan(org.plan, org.trial_ends_at, org.subscription_status, now);
    const days = (PLAN_LIMITS[plan] || PLAN_LIMITS.free).retentionDays;
    return Number.isFinite(days) ? days : null;
}

// Never deletes the SBOM app_latest_sboms points at: the dashboard reads every
// app through it, and deleting it would cascade the app's row away.
// shortcut: SBOMs from the current calendar month are kept on every plan, because the
// monthly scan limit counts them and deleting them would hand that count back.
// Upgrade to a per-month usage counter if a month of free-tier SBOMs costs real storage.
async function pruneExpiredSboms(db, now = new Date()) {
    const { rows: orgs } = await db.query(
        `SELECT o.id, o.plan, o.trial_ends_at, o.subscription_status
           FROM organizations o
          WHERE EXISTS (SELECT 1 FROM sboms s WHERE s.org_id = o.id)`
    );
    let deleted = 0;
    for (const org of orgs) {
        const days = retentionDaysFor(org, now);
        if (days === null) continue;
        const res = await db.query(
            `DELETE FROM sboms s
              WHERE s.org_id = $1
                AND s.created_at < LEAST($2::timestamptz - make_interval(days => $3::int),
                                         date_trunc('month', $2::timestamptz))
                AND NOT EXISTS (SELECT 1 FROM app_latest_sboms l WHERE l.sbom_id = s.id)`,
            [org.id, now, days]
        );
        if (res.rowCount) {
            console.log(`[retention] org ${org.id}: deleted ${res.rowCount} SBOM(s) past the ${days}-day window`);
        }
        deleted += res.rowCount;
    }
    return { orgs: orgs.length, deleted };
}

module.exports = { pruneExpiredSboms, retentionDaysFor };
