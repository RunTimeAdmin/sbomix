'use strict';

const express = require('express');
const db      = require('../db');
const { requireScope, hashApiKey, generateApiKey } = require('../middleware/auth');
const keysRepo = require('../repositories/keysRepo');
const orgsRepo = require('../repositories/orgsRepo');
const { stripe, cancelSubscriptionNow } = require('../stripe');
const { clearCookieHeader } = require('../services/sessionService');

const router = express.Router();

router.get('/api/v1/me', requireScope('sbom:read'), async (req, res) => {
    try {
        const r = await orgsRepo.getSettings(db, req.org.id) || {};
        res.json({
            org:                 req.org.name,
            scopes:              req.scopes || [],
            vuln_alerts:         r.vuln_alerts ?? true,
            plan:                r.plan || 'free',
            subscription_status: r.subscription_status || null,
            current_period_end:  r.current_period_end || null,
        });
    } catch {
        res.json({ org: req.org.name, scopes: req.scopes || [], vuln_alerts: true, plan: 'free' });
    }
});

router.patch('/api/v1/account/settings', requireScope('org:admin'), async (req, res) => {
    const { vuln_alerts } = req.body;
    if (typeof vuln_alerts !== 'boolean') {
        return res.status(400).json({ error: 'vuln_alerts must be a boolean' });
    }
    try {
        await orgsRepo.updateVulnAlerts(db, req.org.id, vuln_alerts);
        res.json({ vuln_alerts });
    } catch (err) {
        console.error('[settings]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.post('/api/v1/keys', requireScope('org:admin'), async (req, res) => {
    const VALID_SCOPES = new Set(['sbom:ingest', 'sbom:read', 'org:admin']);
    const rawName = req.body.name;
    const name    = (typeof rawName === 'string' && rawName.trim()) ? rawName.trim() : 'default';
    const scopes  = req.body.scopes ?? ['sbom:ingest', 'sbom:read'];

    if (rawName !== undefined && (typeof rawName !== 'string' || rawName.length > 100)) {
        return res.status(400).json({ error: 'name must be a string ≤ 100 characters' });
    }
    if (!Array.isArray(scopes) || scopes.length === 0 || !scopes.every(s => VALID_SCOPES.has(s))) {
        return res.status(400).json({ error: 'Invalid scopes', valid: [...VALID_SCOPES] });
    }
    // Omitted: the default lifetime. null: never expires.
    const days = req.body.expires_in_days === undefined ? keysRepo.DEFAULT_KEY_DAYS : req.body.expires_in_days;
    if (days !== null && (!Number.isInteger(days) || days < 1 || days > 730)) {
        return res.status(400).json({ error: 'expires_in_days must be a whole number from 1 to 730, or null for a key that never expires' });
    }

    try {
        const apiKey  = generateApiKey();
        const keyHash = hashApiKey(apiKey);
        const key     = await keysRepo.createKey(db, req.org.id, name, keyHash, scopes, days);
        res.status(201).json({ ...key, api_key: apiKey });
    } catch (err) {
        console.error('[keys/create]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/keys', requireScope('org:admin'), async (req, res) => {
    try {
        const keys = await keysRepo.listKeys(db, req.org.id);
        res.json({ keys });
    } catch (err) {
        console.error('[keys/list]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.delete('/api/v1/keys/:id', requireScope('org:admin'), async (req, res) => {
    try {
        const revoked = await keysRepo.revokeKey(db, req.org.id, req.params.id);
        if (!revoked) return res.status(404).json({ error: 'Key not found' });
        res.json({ revoked: true });
    } catch (err) {
        console.error('[keys/revoke]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.delete('/api/v1/account', requireScope('org:admin'), async (req, res) => {
    if (req.body.confirm !== 'delete my account') {
        return res.status(400).json({ error: 'Set confirm to "delete my account" to proceed' });
    }
    try {
        // Cancel first. Once the org is gone nobody can reach Manage billing,
        // and Stripe would go on charging the card.
        const { rows } = await db.query(
            `SELECT stripe_subscription_id FROM organizations WHERE id = $1`, [req.org.id]
        );
        const subId = rows[0]?.stripe_subscription_id;
        if (subId) {
            if (!stripe) {
                return res.status(503).json({ error: 'Billing is not configured, so your subscription cannot be cancelled. Nothing was deleted.' });
            }
            try {
                await cancelSubscriptionNow(subId);
            } catch (err) {
                console.error('[account/delete] subscription cancel failed:', err.message);
                return res.status(502).json({ error: 'Your subscription could not be cancelled, so nothing was deleted. Try again in a few minutes.' });
            }
        }
        await orgsRepo.deleteOrg(db, req.org.id);
        res.setHeader('Set-Cookie', clearCookieHeader());
        res.status(204).end();
    } catch (err) {
        console.error('[account/delete]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
