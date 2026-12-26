'use strict';

const express   = require('express');
const db        = require('../db');
const { requireScope }              = require('../middleware/auth');
const { diffComponents, diffVulns } = require('../../diff');
const { explainVulnRows }           = require('../../explain');
const { buildAgentTrustReport, renderAgentTrustReportHTML } = require('../../agentTrustReport');
const appsRepo  = require('../repositories/appsRepo');
const sbomsRepo = require('../repositories/sbomsRepo');
const { parsePage, pageOf, PAGE_ERROR } = require('../pagination');
const { isUuid }    = require('../uuid');
const { explainLimiter } = require('../middleware/rateLimits');

// Adapt a stored SBOM row (cyclonedx/aibom JSONB + a few sboms columns) into
// the { cyclonedx, aiBom, components, stats } shape buildAgentTrustReport
// expects — the same shape generateFromDirectory() produces for the CLI.
// aiBom.summary field names differ from pipeline.js's stats (e.g.
// apiProviders -> aiApiProviders); map them explicitly rather than assuming.
function toAgentTrustPipelineResult(sbomRow, components) {
    const summary = sbomRow.aibom?.summary || {};
    return {
        cyclonedx: sbomRow.cyclonedx,
        aiBom: sbomRow.aibom || null,
        components,
        stats: {
            ecosystems:     sbomRow.ecosystems || [],
            aiModels:       summary.aiModels ?? 0,
            aiApiProviders: summary.apiProviders ?? 0,
            aiFrameworks:   summary.frameworks ?? 0,
            aiThreats:      sbomRow.aibom?.threats?.length ?? 0,
            aiCritical:     summary.criticalThreats ?? 0,
            aiHigh:         summary.highThreats ?? 0,
        },
    };
}

const router = express.Router();

router.get('/api/v1/apps', requireScope('sbom:read'), async (req, res) => {
    try {
        const apps = await appsRepo.listApps(db, req.org.id);
        res.json({ apps });
    } catch (err) {
        console.error('[apps]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/vulns', requireScope('sbom:read'), async (req, res) => {
    const page = parsePage(req.query);
    if (!page) return res.status(400).json(PAGE_ERROR);
    try {
        const app = await appsRepo.findByName(db, req.org.id, req.params.name);
        if (!app) return res.status(404).json({ error: 'App not found' });
        const { rows: vulnerabilities, next_offset } = pageOf(await appsRepo.getVulns(db, req.org.id, app.id, page), page);
        res.json({ vulnerabilities, next_offset });
    } catch (err) {
        console.error('[apps/vulns]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/sbom', requireScope('sbom:read'), async (req, res) => {
    try {
        const sbom = await appsRepo.getLatestSbomMeta(db, req.org.id, req.params.name);
        if (!sbom) return res.status(404).json({ error: 'App not found' });
        res.json(sbom);
    } catch (err) {
        console.error('[apps/sbom]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/components', requireScope('sbom:read'), async (req, res) => {
    const page = parsePage(req.query);
    if (!page) return res.status(400).json(PAGE_ERROR);
    try {
        const app = await appsRepo.findByName(db, req.org.id, req.params.name);
        if (!app) return res.status(404).json({ error: 'App not found' });
        const { rows: components, next_offset } = pageOf(await appsRepo.getComponents(db, req.org.id, app.id, page), page);
        res.json({ components, next_offset });
    } catch (err) {
        console.error('[apps/components]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/sbom/download', requireScope('sbom:read'), async (req, res) => {
    const format = (req.query.format || 'cyclonedx').toLowerCase();
    if (!['cyclonedx', 'spdx'].includes(format)) {
        return res.status(400).json({ error: 'format must be cyclonedx or spdx' });
    }
    try {
        const row = await appsRepo.getLatestSbomForDownload(db, req.org.id, req.params.name);
        if (!row) return res.status(404).json({ error: 'App not found' });

        if (format === 'spdx') {
            if (!row.spdx) return res.status(404).json({ error: 'No SPDX document stored for this app' });
            // attachment() quotes the app name safely and adds filename* for non-Latin1 names
            res.attachment(`${req.params.name}-sbom.spdx.json`);
            res.setHeader('Content-Type', 'application/json');
            return res.json(row.spdx);
        }

        res.attachment(`${req.params.name}-sbom.cdx.json`);
        res.setHeader('Content-Type', 'application/vnd.cyclonedx+json');
        res.json(row.cyclonedx);
    } catch (err) {
        console.error('[sbom/download]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/agent-trust-report', requireScope('sbom:read'), async (req, res) => {
    const format = (req.query.format || 'json').toLowerCase();
    if (!['json', 'html'].includes(format)) {
        return res.status(400).json({ error: 'format must be json or html' });
    }
    try {
        const sbomRow = await appsRepo.getLatestSbomForAgentTrustReport(db, req.org.id, req.params.name);
        if (!sbomRow) return res.status(404).json({ error: 'App not found' });

        const components = await sbomsRepo.getComponents(db, sbomRow.id, req.org.id);
        const pipelineResult = toAgentTrustPipelineResult(sbomRow, components);
        // No meta.scanDir here — this report is built from stored data, not a live
        // checkout, so env-file scanning is honestly marked unperformed rather than
        // silently reported as clean. See agentTrustReport.js.
        const report = buildAgentTrustReport(pipelineResult, {
            name: req.params.name, version: sbomRow.version, commitSha: sbomRow.commit_sha, scanTarget: req.params.name,
        });

        if (format === 'html') {
            res.attachment(`${req.params.name}-agent-trust-report.html`);
            res.setHeader('Content-Type', 'text/html; charset=utf-8');
            return res.send(renderAgentTrustReportHTML(report));
        }
        res.attachment(`${req.params.name}-agent-trust-report.json`);
        res.setHeader('Content-Type', 'application/json');
        res.json(report);
    } catch (err) {
        console.error('[agent-trust-report]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/apps/:name/diff', requireScope('sbom:read'), async (req, res) => {
    const { from, to } = req.query;
    if ((from && !isUuid(from)) || (to && !isUuid(to))) {
        return res.status(400).json({ error: 'from and to must be SBOM ids (UUIDs)' });
    }
    try {
        const app = await appsRepo.findByName(db, req.org.id, req.params.name);
        if (!app) return res.status(404).json({ error: 'App not found' });

        let fromId = req.query.from;
        let toId   = req.query.to;

        if (!fromId || !toId) {
            const recent = await sbomsRepo.getRecentTwo(db, app.id);
            if (recent.length < 2) {
                return res.status(409).json({ error: 'Need at least two SBOMs to diff' });
            }
            toId   = toId   || recent[0].id;
            fromId = fromId || recent[1].id;
        }

        const [fromComps, toComps, fromVulns, toVulns, fromMeta, toMeta] = await Promise.all([
            sbomsRepo.getComponents(db, fromId, req.org.id),
            sbomsRepo.getComponents(db, toId,   req.org.id),
            sbomsRepo.getVulns(db, fromId, req.org.id),
            sbomsRepo.getVulns(db, toId,   req.org.id),
            sbomsRepo.getMeta(db, fromId, req.org.id, app.id),
            sbomsRepo.getMeta(db, toId,   req.org.id, app.id),
        ]);

        if (!fromMeta || !toMeta) return res.status(404).json({ error: 'SBOM not found' });

        const compDiff = diffComponents(fromComps, toComps);
        const vulnDiff = diffVulns(fromVulns, toVulns);

        res.json({
            from:    fromMeta,
            to:      toMeta,
            summary: {
                ...compDiff.summary,
                newVulnerabilities:      vulnDiff.introduced.length,
                resolvedVulnerabilities: vulnDiff.resolved.length,
            },
            added:                   compDiff.added,
            removed:                 compDiff.removed,
            updated:                 compDiff.updated,
            newVulnerabilities:      vulnDiff.introduced,
            resolvedVulnerabilities: vulnDiff.resolved,
        });
    } catch (err) {
        console.error('[diff]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.post('/api/v1/apps/:name/explain', requireScope('sbom:read'), explainLimiter, async (req, res) => {
    const explainReady = process.env.EXPLAIN_API_KEY ||
        (process.env.EXPLAIN_BASE_URL || '').includes('localhost') ||
        (process.env.EXPLAIN_BASE_URL || '').includes('127.0.0.1');
    if (!explainReady) {
        return res.status(501).json({ error: 'AI explain is not configured on this server (EXPLAIN_API_KEY not set)' });
    }
    try {
        const app = await appsRepo.findByName(db, req.org.id, req.params.name);
        if (!app) return res.status(404).json({ error: 'App not found' });

        const vulnRows = await appsRepo.getVulnsForExplain(db, req.org.id, app.id);
        if (!vulnRows.length) {
            return res.json({ explanation: 'No active vulnerabilities found for this app.' });
        }

        const explanation = await explainVulnRows(vulnRows, req.params.name);
        res.json({ explanation, vulnerabilityCount: vulnRows.length });
    } catch (err) {
        console.error('[explain]', err.message);
        res.status(500).json({ error: 'Explain failed' });
    }
});

router.get('/api/v1/search', requireScope('sbom:read'), async (req, res) => {
    const { cve, osv } = req.query;
    const id = cve || osv;
    if (!id) return res.status(400).json({ error: 'Provide ?cve= or ?osv= parameter' });
    if (typeof id !== 'string' || id.length > 200) {
        return res.status(400).json({ error: 'cve or osv must be a single value of 200 characters or fewer' });
    }
    const page = parsePage(req.query);
    if (!page) return res.status(400).json(PAGE_ERROR);

    try {
        const { rows: results, next_offset } = pageOf(await appsRepo.searchByCveOrOsv(db, req.org.id, id, page), page);
        res.json({ query: id, exposedApps: results.length, results, next_offset });
    } catch (err) {
        console.error('[search]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/report', requireScope('sbom:read'), async (req, res) => {
    try {
        const { summary, topVulns, topApps } = await appsRepo.getReport(db, req.org.id);
        res.json({ summary, topVulnerabilities: topVulns, mostExposedApps: topApps });
    } catch (err) {
        console.error('[report]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
