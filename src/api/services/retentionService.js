'use strict';

// Deletes SBOMs that are past the org's plan history window (retentionDays,
// shown as History on the pricing page). The scan worker runs it once a day, and
// only when SBOM_RETENTION_ENABLED=true: off by default, so a self-hosted API keeps
// everything unless its operator turns this on.

const { PLAN_LIMITS, resolveEffectivePlan } = require('../plans');

function retentionEnabled(env = process.env) {
    return env.SBOM_RETENTION_ENABLED === 'true';
}

// Days of history the org's current plan keeps, or null when nothing expires.
// An expired trial or a lapsed subscription gets the free window; past_due keeps
// the paid one while Stripe retries the card.
function retentionDaysFor(org, now = new Date()) {
    const plan = resolveEffectivePlan(org.plan, org.trial_ends_at, org.subscription_status, now);
    const days = (PLAN_LIMITS[plan] || PLAN_LIMITS.free).retentionDays;
    return Number.isFinite(days) ? days : null;
}

// Never deletes an app's newest SBOM: not the one app_latest_sboms points at (the
// dashboard lists apps through it, and deleting it would cascade the row away), and
// not one with no newer SBOM for its app (the per-app reads sort sboms by date).
// The cutoff uses the database clock, the same one the monthly scan limit counts
// with; tests pass a fixed `now` instead.
// shortcut: SBOMs from the current calendar month are kept on every plan, because the
// monthly scan limit counts them and deleting them would hand that count back.
// Upgrade to a per-month usage counter if a month of free-tier SBOMs costs real storage.
// shortcut: runs inside the worker's poll loop, and scan_jobs.sbom_id has no index, so
// each deleted SBOM scans scan_jobs. Upgrade (index, batches) once scan_jobs reaches
// six figures or a run takes long enough to hold up queued scans.
// shortcut: components and vulnerabilities belong to the org, not the SBOM, so rows
// for packages no remaining SBOM lists stay behind (queries join through
// sbom_components and never show them). Prune them once those tables grow large.
async function pruneExpiredSboms(db, now = null) {
    const { rows: orgs } = await db.query(
        `SELECT o.id, o.plan, o.trial_ends_at, o.subscription_status
           FROM organizations o
          WHERE EXISTS (SELECT 1 FROM sboms s WHERE s.org_id = o.id)`
    );
    let deleted = 0;
    for (const org of orgs) {
        const days = retentionDaysFor(org, now || new Date());
        if (days === null) continue;
        try {
            const res = await db.query(
                `WITH t AS (SELECT COALESCE($2::timestamptz, NOW()) AS now)
                 DELETE FROM sboms s USING t
                  WHERE s.org_id = $1
                    AND s.created_at < LEAST(t.now - make_interval(days => $3::int),
                                             date_trunc('month', t.now))
                    AND NOT EXISTS (SELECT 1 FROM app_latest_sboms l WHERE l.sbom_id = s.id)
                    AND EXISTS (SELECT 1 FROM sboms n
                                 WHERE n.app_id = s.app_id AND n.created_at > s.created_at)`,
                [org.id, now, days]
            );
            if (res.rowCount) {
                console.log(`[retention] org ${org.id}: deleted ${res.rowCount} SBOM(s) past the ${days}-day window`);
            }
            deleted += res.rowCount;
        } catch (err) {
            console.error(`[retention] org ${org.id}: ${err.message}`);   // the other orgs still run
        }
    }
    return { orgs: orgs.length, deleted };
}

module.exports = { pruneExpiredSboms, retentionDaysFor, retentionEnabled };
