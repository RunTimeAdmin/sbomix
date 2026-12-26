'use strict';

// Keeps the kev_catalog table and the vulnerabilities.kev flags in step with
// CISA's KEV catalog. API server only; the fetch itself is shared with the CLI.

const db = require('../db');
const { fetchKEVList } = require('../../kev');

const REFRESH_MS = 24 * 60 * 60 * 1000;

async function refreshKEV() {
    try {
        const vulns = await fetchKEVList();
        if (!vulns) return;
        if (!vulns.length) throw new Error('empty response');

        await db.query(
            `INSERT INTO kev_catalog (cve_id, date_added, due_date, ransomware_use, refreshed_at)
             SELECT t.cve_id, t.date_added::date, t.due_date::date, t.ransomware_use, NOW()
             FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[])
                  AS t(cve_id, date_added, due_date, ransomware_use)
             ON CONFLICT (cve_id) DO UPDATE
               SET date_added     = EXCLUDED.date_added,
                   due_date       = EXCLUDED.due_date,
                   ransomware_use = EXCLUDED.ransomware_use,
                   refreshed_at   = NOW()`,
            [
                vulns.map(v => v.cveID),
                vulns.map(v => v.dateAdded),
                vulns.map(v => v.dueDate),
                vulns.map(v => v.knownRansomwareCampaignUse),
            ]
        );

        // Flag all matching vulnerabilities across all orgs. The rows are locked in the order
        // the inserts use (see upsertVulns), or the two can deadlock.
        await db.query(
            `WITH hit AS (
                 SELECT v.id FROM vulnerabilities v
                 WHERE v.kev = FALSE
                   AND EXISTS (SELECT 1 FROM kev_catalog k WHERE k.cve_id = v.cve_id OR k.cve_id = v.osv_id)
                 ORDER BY v.component_id, v.osv_id
                 FOR NO KEY UPDATE OF v)
             UPDATE vulnerabilities v SET kev = TRUE FROM hit WHERE v.id = hit.id`
        );
        // Unflag any that were removed from the catalog (rare)
        await db.query(
            `WITH gone AS (
                 SELECT v.id FROM vulnerabilities v
                 WHERE v.kev = TRUE
                   AND NOT EXISTS (SELECT 1 FROM kev_catalog k WHERE k.cve_id = v.cve_id OR k.cve_id = v.osv_id)
                 ORDER BY v.component_id, v.osv_id
                 FOR NO KEY UPDATE OF v)
             UPDATE vulnerabilities v SET kev = FALSE FROM gone WHERE v.id = gone.id`
        );

        console.log(`[kev] Synced ${vulns.length} entries`);
    } catch (err) {
        console.error('[kev] Refresh failed:', err.message);
    }
}

// Called after ingest/osv-enrich to immediately flag new vulns without waiting
// for the next 24h refresh cycle.
function applyKEVAfterIngest(orgId) {
    return db.query(
        `WITH hit AS (
             SELECT v.id FROM vulnerabilities v
             WHERE v.org_id = $1 AND v.kev = FALSE
               AND EXISTS (SELECT 1 FROM kev_catalog k WHERE k.cve_id = v.cve_id OR k.cve_id = v.osv_id)
             ORDER BY v.component_id, v.osv_id
             FOR NO KEY UPDATE OF v)
         UPDATE vulnerabilities v SET kev = TRUE FROM hit WHERE v.id = hit.id`,
        [orgId]
    ).catch(err => console.error('[kev:ingest]', err.message));
}

let _timer = null;
function startKEVRefresh() {
    refreshKEV();
    _timer = setInterval(refreshKEV, REFRESH_MS);
    if (_timer.unref) _timer.unref(); // don't block process exit
}

module.exports = { startKEVRefresh, refreshKEV, applyKEVAfterIngest };
