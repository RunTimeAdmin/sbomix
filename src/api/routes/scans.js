'use strict';

const express = require('express');
const db      = require('../db');
const { requireScope }         = require('../middleware/auth');
const { scanLimiter }          = require('../middleware/rateLimits');
const { enqueueScanJob, countActiveScansForOrg } = require('../services/scanQueue');
const { parseGitHubTarget, assertSafeRef } = require('../../github');
const scanJobsRepo             = require('../repositories/scanJobsRepo');
const orgsRepo                 = require('../repositories/orgsRepo');
const { PLAN_LIMITS, resolveEffectivePlan } = require('../plans');
const { isUuid }               = require('../uuid');

const router = express.Router();

router.post('/api/v1/scan', scanLimiter, requireScope('sbom:ingest'), async (req, res) => {
    const { repo, ref, token } = req.body;

    if (!repo || typeof repo !== 'string' || !repo.trim()) {
        return res.status(400).json({ error: 'repo is required (e.g. "owner/repo")' });
    }
    if (repo.length > 300) {
        return res.status(400).json({ error: 'repo must be 300 characters or fewer' });
    }
    if (ref !== undefined && ref !== null && (typeof ref !== 'string' || ref.length > 250)) {
        return res.status(400).json({ error: 'ref must be a string of 250 characters or fewer' });
    }
    const cleanRepo = repo.trim();
    const cleanRef  = (ref && typeof ref === 'string' && ref.trim()) ? ref.trim() : null;

    if (!parseGitHubTarget(cleanRepo)) {
        return res.status(400).json({ error: 'Invalid repo format. Use owner/repo or owner/repo@branch.' });
    }
    try { assertSafeRef(cleanRef); assertSafeRef(parseGitHubTarget(cleanRepo).ref); } catch {
        return res.status(400).json({ error: 'ref is not a valid git branch or tag name' });
    }
    if (token !== undefined) {
        return res.status(501).json({ error: 'Private repository scanning is not supported via the hosted API. Use the sbomix CLI locally instead.' });
    }

    try {
        // Check and enqueue under the org row lock, so parallel requests cannot
        // all pass the monthly or active-scan check before any job is inserted.
        const { status, body } = await db.tx(async (client) => {
            const org    = await orgsRepo.lockForPlanLimits(client, req.org.id);
            const plan   = resolveEffectivePlan(org?.plan, org?.trial_ends_at, org?.subscription_status);
            const limits = PLAN_LIMITS[plan] || PLAN_LIMITS.free;

            const { rows: scanRows } = await client.query(
                `SELECT COUNT(*) AS cnt FROM scan_jobs WHERE org_id = $1 AND created_at >= date_trunc('month', NOW())`,
                [req.org.id]
            );
            if (Number(scanRows[0].cnt) >= limits.scansPerMonth) {
                return { status: 402, body: {
                    error: `Monthly scan limit reached (${limits.scansPerMonth.toLocaleString()} for ${plan} plan). Upgrade or wait until next month.`,
                    upgrade: true,
                } };
            }

            const active = await countActiveScansForOrg(req.org.id, client);
            if (active >= 2) {
                return { status: 429, body: { error: 'You already have active scans running. Wait for them to complete.' } };
            }

            const jobId = await enqueueScanJob(req.org.id, cleanRepo, cleanRef, client);
            return { status: 202, body: { jobId } };
        });
        res.status(status).json(body);
    } catch (err) {
        console.error('[scan/create]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/scan', requireScope('sbom:read'), async (req, res) => {
    try {
        const jobs = await scanJobsRepo.listForOrg(db, req.org.id);
        res.json({ jobs });
    } catch (err) {
        console.error('[scan/list]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/scan/:jobId', requireScope('sbom:read'), async (req, res) => {
    if (!isUuid(req.params.jobId)) return res.status(404).json({ error: 'Job not found' });
    try {
        const job = await scanJobsRepo.findById(db, req.org.id, req.params.jobId);
        if (!job) return res.status(404).json({ error: 'Job not found' });
        res.json(job);
    } catch (err) {
        console.error('[scan/get]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
