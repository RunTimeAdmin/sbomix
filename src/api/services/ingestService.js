'use strict';

const orgsRepo = require('../repositories/orgsRepo');
const { PLAN_LIMITS, resolveEffectivePlan } = require('../plans');
const { text, isLocal, LINK, QUERY } = require('../../component');
const { reportable, serverName, programName, packageVersion } = require('../../parsers/agentic');

class PlanLimitError extends Error {}

// Runs inside the ingest transaction, after the org row is locked, so parallel
// ingests (CLI or hosted-scan worker) cannot all pass the same check.
async function enforcePlanLimits(client, orgId, appName) {
    const org    = await orgsRepo.lockForPlanLimits(client, orgId);
    const plan   = resolveEffectivePlan(org?.plan, org?.trial_ends_at, org?.subscription_status);
    const limits = PLAN_LIMITS[plan] || PLAN_LIMITS.free;

    const { rows: [apps] } = await client.query(
        `SELECT COUNT(*) AS cnt, COALESCE(BOOL_OR(name = $2), FALSE) AS has_app
         FROM applications WHERE org_id = $1`,
        [orgId, appName]
    );
    if (!apps.has_app && Number(apps.cnt) >= limits.apps) {
        throw new PlanLimitError(
            `Your ${plan} plan supports up to ${limits.apps} app${limits.apps === 1 ? '' : 's'}. Upgrade to add more.`
        );
    }

    const { rows: [scans] } = await client.query(
        `SELECT COUNT(*) AS cnt FROM sboms
         WHERE org_id = $1 AND created_at >= date_trunc('month', NOW())`,
        [orgId]
    );
    if (Number(scans.cnt) >= limits.scansPerMonth) {
        throw new PlanLimitError(
            `Monthly scan limit reached (${limits.scansPerMonth.toLocaleString()} for ${plan} plan). Upgrade or wait until next month.`
        );
    }
}

// One row per purl. Postgres rejects an INSERT ... ON CONFLICT DO UPDATE that
// touches the same row twice in one statement (SQLSTATE 21000), and SBOMs from
// other tools often repeat a purl (monorepos list it once per path). First wins,
// but one that is installed goes before the project's own, like in the CLI.
function dedupeComponents(cdxComponents) {
    const byPurl = new Map();
    for (const c of cdxComponents || []) {
        if (typeof c?.purl !== 'string' || !c.purl) continue;
        const first = byPurl.get(c.purl);
        if (!first || (isLocal(first) && !isLocal(c))) byPurl.set(c.purl, c);
    }
    return [...byPurl.values()];
}

// One row per (component, advisory) for the same reason. Entries without an id
// are skipped: vulnerabilities.osv_id is NOT NULL.
function buildVulnRows(cdxVulns, purlToCompId) {
    const byKey = new Map();
    for (const v of cdxVulns || []) {
        const osvId = typeof v?.id === 'string' && v.id ? v.id : null;
        if (!osvId) continue;
        const cveId  = v.advisories?.find(a => a.title?.startsWith('CVE-'))?.title
                    || (osvId.startsWith('CVE-') ? osvId : null);
        const rating   = v.ratings?.[0];
        const severity = rating?.severity?.toUpperCase();
        for (const affected of (v.affects || [])) {
            const compId = purlToCompId.get(affected?.ref);
            const key    = `${compId}\u0000${osvId}`;
            if (!compId || byKey.has(key)) continue;
            byKey.set(key, {
                compId, osvId, cveId,
                severity:  severity && severity !== 'UNKNOWN' ? severity : null,
                cvssScore: rating?.score ?? null,
                title:     v.description || null,
            });
        }
    }
    return [...byKey.values()];
}

// The AI summary columns come from the AI-BOM's own evidence (components,
// threats, agentic boundaries), the way component and vulnerability counts come
// from the CycloneDX, so the dashboard summary cannot disagree with the stored
// document. Same formulas as the CLI (src/aibom.js). Client stats are used only
// when no AI-BOM was sent.
function deriveAiSummary(aibom, stats) {
    const asCount = (n) => (Number.isInteger(n) && n >= 0 && n <= 2147483647 ? n : 0);
    const asScore = (n) => (Number.isInteger(n) && n >= 0 && n <= 100 ? n : null);
    if (!aibom || typeof aibom !== 'object') {
        return {
            aiModels:         asCount(stats?.aiModels),
            aiThreats:        asCount(stats?.aiThreats),
            aiCritical:       asCount(stats?.aiCritical),
            leastAgencyScore: asScore(stats?.leastAgencyScore),
        };
    }
    const components = Array.isArray(aibom.components) ? aibom.components : [];
    const threats    = Array.isArray(aibom.threats)    ? aibom.threats    : [];
    return {
        aiModels:   components.filter(c => ['model-weights', 'code-reference'].includes(c?.aiMetadata?.role)).length,
        aiThreats:  threats.length,
        aiCritical: threats.filter(t => String(t?.severity ?? '').toUpperCase() === 'CRITICAL').length,
        leastAgencyScore: asScore(aibom.agentic?.boundaries?.leastAgencyScore),
    };
}

const MAX_MCP_SERVERS = 1000;

const listedServers = (aibom) => {
    const servers = aibom?.agentic?.mcpServers;
    return Array.isArray(servers) ? servers.slice(0, MAX_MCP_SERVERS).filter((s) => s && typeof s === 'object') : [];
};

// Older CLI versions send more of the MCP settings than a report needs.
function trimAibom(aibom) {
    if (!aibom || typeof aibom !== 'object') return aibom || null;
    const out = { ...aibom };
    if (Array.isArray(aibom.agentic?.mcpServers)) out.agentic = { ...aibom.agentic, mcpServers: listedServers(aibom).map(reportable) };
    if (Array.isArray(aibom.components)) {
        out.components = aibom.components.map((c) => (c?.aiMetadata?.command
            ? { ...c, aiMetadata: { ...c.aiMetadata, command: programName(c.aiMetadata.command) } } : c));
    }
    return out;
}

// sbomix 2.4.0 and older
const OLD_CLI = /^(?:[01]\.|2\.[0-3]\.|2\.4\.0$)/;

// True for AI names and versions in the form older CLI versions wrote. They are part of
// every reference in the files, so such a project has to be scanned again.
function isOldForm({ cyclonedx, aibom }) {
    const tools = cyclonedx?.metadata?.tools;
    const cli   = [tools?.components ?? tools].flat().find((tool) => tool?.name === 'sbomix');
    if (!OLD_CLI.test(text(cli?.version) ?? '')) return false;

    // It took the version from the first argument with an "@" and a number
    const oldVersion = ({ command, args }) => {
        const words = Array.isArray(args) ? args.filter(text) : [];
        const word  = words.find((a) => /@\d/.test(a));
        return word !== undefined && !/^(?:--from=)?git\+/.test(word) && packageVersion(text(command), words) !== word.split('@').pop();
    };
    const oldComponent = (c) => {
        const name = text(c?.name) ?? '';
        if (name.startsWith('mcp:')) return !/^(?:unpinned|\d[\w.+-]*)$/.test(text(c.version) ?? '') || serverName(name.slice(4)) !== name.slice(4);
        if (name.startsWith('prompt:') || !['machine-learning-model', 'data'].includes(c?.type)) return false;
        return (LINK.test(name) && /[?#@]/.test(name)) || QUERY.test(name) || /(?:^|[\s;])[\w-]+\s*=/.test(name);
    };
    return listedServers(aibom).some(oldVersion) || (Array.isArray(cyclonedx.components) && cyclonedx.components.some(oldComponent));
}

async function executeIngestTx(client, orgId, appName, { version, commit, branch, cyclonedx, spdx, stats, aibom }) {
    await enforcePlanLimits(client, orgId, appName);

    const components      = dedupeComponents(cyclonedx.components);
    const ai              = deriveAiSummary(aibom, stats);
    // One count per (affected component, advisory), as the CLI counts and as the
    // OSV recount counts stored rows. A repeated entry, or one without an id, adds nothing.
    const pairs = new Map();   // ref \0 id -> critical?
    for (const v of cyclonedx.vulnerabilities || []) {
        if (typeof v?.id !== 'string' || !v.id) continue;
        const critical = v.ratings?.some(r => r.severity?.toUpperCase() === 'CRITICAL') === true;
        const refs = (v.affects || []).map(a => a?.ref).filter(r => typeof r === 'string');
        for (const ref of refs.length ? refs : ['']) {
            const key = `${ref}\u0000${v.id}`;
            pairs.set(key, pairs.get(key) || critical);
        }
    }
    const cdxVulnCount     = pairs.size;
    const cdxCriticalCount = [...pairs.values()].filter(Boolean).length;
    const appRes = await client.query(
        `INSERT INTO applications (org_id, name)
         VALUES ($1, $2)
         ON CONFLICT (org_id, name) DO UPDATE SET name = EXCLUDED.name
         RETURNING id`,
        [orgId, appName]
    );
    const appId = appRes.rows[0].id;

    const sbomRes = await client.query(
        `INSERT INTO sboms
           (app_id, org_id, version, commit_sha, branch, cyclonedx, spdx, aibom,
            component_count, vulnerability_count, critical_count,
            quality_score, ecosystems, elapsed_ms,
            ai_models, ai_threats, ai_critical, least_agency_score, generated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,NOW())
         RETURNING id`,
        [
            appId, orgId, version, commit, branch,
            cyclonedx, spdx || null, trimAibom(aibom),
            components.length,
            cdxVulnCount,
            cdxCriticalCount,
            stats?.qualityScore ?? null,
            stats?.ecosystems ?? [],
            stats?.elapsedMs ?? null,
            ai.aiModels,
            ai.aiThreats,
            ai.aiCritical,
            ai.leastAgencyScore,
        ]
    );
    const sbomId = sbomRes.rows[0].id;

    await client.query(
        `INSERT INTO app_latest_sboms
           (app_id, org_id, sbom_id, created_at,
            component_count, vulnerability_count, critical_count, quality_score, ecosystems)
         VALUES ($1,$2,$3,NOW(),$4,$5,$6,$7,$8)
         ON CONFLICT (app_id) DO UPDATE
           SET sbom_id             = EXCLUDED.sbom_id,
               created_at          = EXCLUDED.created_at,
               component_count     = EXCLUDED.component_count,
               vulnerability_count = EXCLUDED.vulnerability_count,
               critical_count      = EXCLUDED.critical_count,
               quality_score       = EXCLUDED.quality_score,
               ecosystems          = EXCLUDED.ecosystems
         WHERE app_latest_sboms.created_at <= EXCLUDED.created_at`,
        [
            appId, orgId, sbomId,
            components.length,
            cdxVulnCount,
            cdxCriticalCount,
            stats?.qualityScore ?? null,
            stats?.ecosystems ?? [],
        ]
    );

    const rootPurl    = cyclonedx.metadata?.component?.purl;
    const directPurls = new Set(
        cyclonedx.dependencies?.find(d => d.ref === rootPurl)?.dependsOn ?? []
    );

    if (!components.length) return { sbomId, purlToCompId: new Map(), appId, ai };

    const purls      = components.map(c => c.purl);
    const names      = components.map(c => c.name);
    const versions   = components.map(c => c.version);
    const ecosystems = components.map(c => c.purl.split(':')[1]?.split('/')[0] ?? 'unknown');
    const licenses   = components.map(c =>
        c.licenses?.[0]?.license?.id || c.licenses?.[0]?.license?.name || c.licenses?.[0]?.expression || null);

    const { rows: compRows } = await client.query(
        `INSERT INTO components (org_id, purl, name, version, ecosystem, license, is_own)
         SELECT $1, t.purl, t.name, t.version, t.ecosystem, t.license, t.is_own
         FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::boolean[])
              AS t(purl, name, version, ecosystem, license, is_own)
         ON CONFLICT (org_id, purl, is_own) DO UPDATE
           SET license = COALESCE(EXCLUDED.license, components.license)
         RETURNING purl, id`,
        [orgId, purls, names, versions, ecosystems, licenses, components.map(isLocal)]
    );

    const purlToCompId = new Map(compRows.map(r => [r.purl, r.id]));

    const linkRows = components
        .map(c => ({ id: purlToCompId.get(c.purl), scope: c.scope ?? 'required', direct: directPurls.has(c.purl) }))
        .filter(r => r.id);

    if (linkRows.length) {
        await client.query(
            `INSERT INTO sbom_components (sbom_id, component_id, scope, is_direct)
             SELECT $1, t.comp_id, t.scope, t.is_direct
             FROM UNNEST($2::uuid[], $3::text[], $4::boolean[])
                  AS t(comp_id, scope, is_direct)
             ON CONFLICT DO NOTHING`,
            [sbomId, linkRows.map(r => r.id), linkRows.map(r => r.scope), linkRows.map(r => r.direct)]
        );
    }

    const vulnRows = buildVulnRows(cyclonedx.vulnerabilities, purlToCompId);
    if (vulnRows.length) {
        await client.query(
            `INSERT INTO vulnerabilities
               (component_id, org_id, osv_id, cve_id, severity, cvss_score, fixed_version, title)
             SELECT t.comp_id, $1, t.osv_id, t.cve_id, t.severity, t.cvss_score, NULL, t.title
             FROM UNNEST($2::uuid[], $3::text[], $4::text[], $5::text[], $6::numeric[], $7::text[])
                  AS t(comp_id, osv_id, cve_id, severity, cvss_score, title)
             ORDER BY t.comp_id, t.osv_id
             ON CONFLICT (component_id, osv_id) DO UPDATE
               SET cve_id       = COALESCE(EXCLUDED.cve_id, vulnerabilities.cve_id),
                   title        = COALESCE(EXCLUDED.title, vulnerabilities.title),
                   severity     = COALESCE(EXCLUDED.severity, vulnerabilities.severity),
                   cvss_score   = COALESCE(EXCLUDED.cvss_score, vulnerabilities.cvss_score),
                   last_checked = NOW()`,
            [orgId,
             vulnRows.map(r => r.compId), vulnRows.map(r => r.osvId),
             vulnRows.map(r => r.cveId),  vulnRows.map(r => r.severity),
             vulnRows.map(r => r.cvssScore), vulnRows.map(r => r.title)]
        );
    }

    return { sbomId, purlToCompId, appId, ai };
}

module.exports = { executeIngestTx, PlanLimitError, dedupeComponents, buildVulnRows, deriveAiSummary, trimAibom, isOldForm };
