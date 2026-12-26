'use strict';

const db              = require('../db');
const { enrichWithOSV } = require('../../osv');
const { isLocal }       = require('../../component');
const { dedupeComponents } = require('./ingestService');

// A pushed SBOM can match a million (component, advisory) pairs. They are stored in
// chunks, so other requests run in between, and only up to a limit.
const CHUNK    = 5_000;
const MAX_ROWS = 50_000;

async function osvEnrichAsync(orgId, cdxComponents, purlToCompId, sbomId) {
    // One entry per purl, and one row per (component, advisory) below: OSV results
    // are copied to every duplicate, and an upsert that touches the same row twice
    // fails as a whole (SQLSTATE 21000), which would drop this enrichment silently.
    const components = dedupeComponents(cdxComponents.filter(c => !isLocal(c))).map(c => ({
        name:      c.group ? `${c.group}/${c.name}` : c.name,
        version:   c.version || 'unknown',
        purl:      c.purl,
        ecosystem: c.purl.split(':')[1]?.split('/')[0] ?? 'unknown',
    }));

    await enrichWithOSV(components, { timeout: 20000 });

    let stored = 0;
    try {
        const rows = vulnRows(components, purlToCompId);
        for (let chunk = take(rows, CHUNK); chunk.length > 0; chunk = take(rows, Math.min(CHUNK, MAX_ROWS - stored))) {
            await upsertVulns(orgId, chunk);
            stored += chunk.length;
        }
    } finally {
        if (stored > 0 && sbomId) await updateCounts(orgId, sbomId);
    }
    const total = components.reduce((n, c) => n + (c.vulnerabilities?.length ?? 0), 0);
    if (stored === MAX_ROWS && total > stored) {
        console.warn(`[osv-enrich] sbom ${sbomId}: stored ${stored} of ${total} vulnerabilities, critical ones first`);
    }
}

async function updateCounts(orgId, sbomId) {
    await db.query(
        `UPDATE sboms s
         SET vulnerability_count = v.total,
             critical_count      = v.critical
         FROM (
             SELECT COUNT(*)                                        AS total,
                    COUNT(*) FILTER (WHERE v2.severity = 'CRITICAL') AS critical
             FROM vulnerabilities v2
             JOIN sbom_components sc ON sc.component_id = v2.component_id
             WHERE sc.sbom_id = $1 AND v2.org_id = $2
         ) v
         WHERE s.id = $1`,
        [sbomId, orgId]
    );
    await db.query(
        `UPDATE app_latest_sboms als
         SET vulnerability_count = s.vulnerability_count,
             critical_count      = s.critical_count
         FROM sboms s
         WHERE s.id = $1 AND als.sbom_id = $1`,
        [sbomId]
    );
}

// One row per (component, advisory), critical ones first.
function* vulnRows(components, purlToCompId) {
    const seen = new Set();
    for (const critical of [true, false]) {
        for (const comp of components) {
            const compId = purlToCompId.get(comp.purl);
            if (!compId) continue;
            for (const v of comp.vulnerabilities ?? []) {
                if (!v.id || (v.severity === 'CRITICAL') !== critical) continue;
                const key = `${compId}\u0000${v.id}`;
                if (seen.has(key)) continue;
                seen.add(key);
                yield {
                    compId,
                    osvId:        v.id,
                    cveId:        v.aliases?.find(a => a.startsWith('CVE-')) ?? null,
                    severity:     v.severity === 'UNKNOWN' ? null : v.severity,
                    cvssScore:    v.cvss,
                    fixedVersion: v.fixedIn?.[0] ?? null,
                    title:        v.summary || null,
                };
            }
        }
    }
}

function take(rows, n) {
    const out = [];
    while (out.length < n) {
        const { value, done } = rows.next();
        if (done) break;
        out.push(value);
    }
    return out;
}

// Sorted, like in ingestService: two that write the same rows in another order can deadlock.
async function upsertVulns(orgId, rows) {
    await db.query(
        `INSERT INTO vulnerabilities
           (component_id, org_id, osv_id, cve_id, severity, cvss_score, fixed_version, title)
         SELECT t.comp_id, $1, t.osv_id, t.cve_id, t.severity, t.cvss_score, t.fixed_version, t.title
         FROM UNNEST($2::uuid[], $3::text[], $4::text[], $5::text[], $6::numeric[], $7::text[], $8::text[])
              AS t(comp_id, osv_id, cve_id, severity, cvss_score, fixed_version, title)
         ORDER BY t.comp_id, t.osv_id
         ON CONFLICT (component_id, osv_id) DO UPDATE
           SET cve_id        = COALESCE(EXCLUDED.cve_id, vulnerabilities.cve_id),
               title         = COALESCE(EXCLUDED.title, vulnerabilities.title),
               severity      = COALESCE(EXCLUDED.severity, vulnerabilities.severity),
               cvss_score    = COALESCE(EXCLUDED.cvss_score, vulnerabilities.cvss_score),
               fixed_version = COALESCE(EXCLUDED.fixed_version, vulnerabilities.fixed_version),
               last_checked  = NOW()`,
        [orgId,
         rows.map(r => r.compId),
         rows.map(r => r.osvId),
         rows.map(r => r.cveId),
         rows.map(r => r.severity),
         rows.map(r => r.cvssScore),
         rows.map(r => r.fixedVersion),
         rows.map(r => r.title)]
    );
}

module.exports = { osvEnrichAsync };
