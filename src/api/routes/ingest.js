'use strict';

const express = require('express');
const db      = require('../db');
const { requireScope }         = require('../middleware/auth');
const { ingestLimiter }        = require('../middleware/rateLimits');
const { executeIngestTx, isOldForm, PlanLimitError } = require('../services/ingestService');
const { osvEnrichAsync }       = require('../services/postIngestAnalysis');
const { sendVulnAlertIfNew }   = require('../services/emailService');
const { validateCycloneDX }    = require('../../generators/cyclonedx');
const { applyKEVAfterIngest }  = require('../services/kevService');

const router = express.Router();

router.post('/api/v1/ingest', ingestLimiter, requireScope('sbom:ingest'), async (req, res) => {
    const { app: appName, version, commit, branch, cyclonedx, spdx, stats, aibom } = req.body;

    // ── Validate the request body before touching the database ──
    if (!appName || typeof appName !== 'string') {
        return res.status(400).json({ error: 'app must be a non-empty string' });
    }
    if (appName.length > 200) {
        return res.status(400).json({ error: 'app name must be 200 characters or fewer' });
    }
    if (!cyclonedx || typeof cyclonedx !== 'object') {
        return res.status(400).json({ error: 'cyclonedx must be an object' });
    }
    const cdxCheck = validateCycloneDX(cyclonedx);
    if (!cdxCheck.valid) {
        return res.status(400).json({ error: 'Invalid CycloneDX document', details: cdxCheck.errors });
    }
    const MAX_COMPONENTS = 10_000;
    if ((cyclonedx.components?.length ?? 0) > MAX_COMPONENTS) {
        return res.status(400).json({ error: `SBOM may not contain more than ${MAX_COMPONENTS} components` });
    }
    if (isOldForm({ cyclonedx, aibom })) {
        return res.status(400).json({ error: 'These AI reports are in the form of an older sbomix version. Update sbomix, scan again and upload the new files.' });
    }
    if (version  !== undefined && (typeof version  !== 'string' || version.length  > 100)) {
        return res.status(400).json({ error: 'version must be a string ≤ 100 characters' });
    }
    if (commit   !== undefined && (typeof commit   !== 'string' || commit.length   > 64)) {
        return res.status(400).json({ error: 'commit must be a string ≤ 64 characters' });
    }
    if (branch   !== undefined && (typeof branch   !== 'string' || branch.length   > 250)) {
        return res.status(400).json({ error: 'branch must be a string ≤ 250 characters' });
    }
    if (stats !== undefined) {
        if (typeof stats !== 'object' || Array.isArray(stats)) {
            return res.status(400).json({ error: 'stats must be an object' });
        }
        if (stats.totalComponents !== undefined && (typeof stats.totalComponents !== 'number' || stats.totalComponents < 0)) {
            return res.status(400).json({ error: 'stats.totalComponents must be a non-negative number' });
        }
        if (stats.critical !== undefined && (typeof stats.critical !== 'number' || stats.critical < 0)) {
            return res.status(400).json({ error: 'stats.critical must be a non-negative number' });
        }
    }

    try {
        const { sbomId, purlToCompId, appId, ai } = await db.tx((client) =>
            executeIngestTx(client, req.org.id, appName, { version, commit, branch, cyclonedx, spdx, stats, aibom })
        );

        // What was stored (derived from the AI-BOM), not what the client claimed.
        res.status(201).json({
            sbomId,
            aiModels:         ai.aiModels,
            aiThreats:        ai.aiThreats,
            aiCritical:       ai.aiCritical,
            leastAgencyScore: ai.leastAgencyScore,
        });

        // shortcut: OSV/KEV enrichment and the alert email run in this process after
        // the 201; a restart in the middle drops them for this SBOM, with no retry (the
        // scan worker does the same). Upgrade to a job the worker picks up from the
        // database once SBOM volume means a lost enrichment could go unnoticed.
        // An SBOM without ratings (the CLI up to 2.2.0 sent none) gets them from OSV.
        if (!cyclonedx.vulnerabilities?.some((v) => v?.ratings?.length) && purlToCompId.size > 0) {
            osvEnrichAsync(req.org.id, cyclonedx.components.filter(c => c.purl), purlToCompId, sbomId)
                .then(() => {
                    applyKEVAfterIngest(req.org.id);
                    return sendVulnAlertIfNew(req.org.id, appId, appName);
                })
                .catch(err => console.error('[osv-enrich]', err.message));
        } else {
            applyKEVAfterIngest(req.org.id);
            sendVulnAlertIfNew(req.org.id, appId, appName)
                .catch(err => console.error('[vuln-alert]', err.message));
        }
    } catch (err) {
        if (err instanceof PlanLimitError) {
            return res.status(402).json({ error: err.message, upgrade: true });
        }
        console.error('[ingest]', err.message);
        res.status(500).json({ error: 'Ingest failed' });
    }
});

module.exports = router;
