'use strict';

const express = require('express');
const { requireScope }   = require('../middleware/auth');
const componentsRepo     = require('../repositories/componentsRepo');
const vexRepo            = require('../repositories/vexRepo');
const db                 = require('../db');
const { parsePage, pageOf, PAGE_ERROR } = require('../pagination');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const VEX_STATUSES       = new Set(['not_affected', 'affected', 'fixed', 'under_investigation']);
const VEX_JUSTIFICATIONS = new Set([
    'component_not_present', 'vulnerable_code_not_present',
    'vulnerable_code_not_in_execute_path',
    'vulnerable_code_cannot_be_controlled_by_adversary',
    'inline_mitigations_already_exist',
]);

// Writes need org:admin: a not_affected statement hides a finding from reports
// and alerts, so a leaked CI ingest key must not be able to make one.
router.post('/api/v1/vex', requireScope('org:admin'), async (req, res) => {
    const { component_id, osv_id, status, justification, impact_statement } = req.body;

    if (typeof component_id !== 'string' || !UUID_RE.test(component_id)) {
        return res.status(400).json({ error: 'component_id must be a UUID string' });
    }
    if (!osv_id || typeof osv_id !== 'string' || osv_id.length > 200) {
        return res.status(400).json({ error: 'osv_id must be a non-empty string of 200 characters or fewer' });
    }
    if (!VEX_STATUSES.has(status)) {
        return res.status(400).json({ error: 'status must be one of: ' + [...VEX_STATUSES].join(', ') });
    }
    if (status === 'not_affected' && !justification) {
        return res.status(400).json({ error: 'justification is required when status is not_affected' });
    }
    if (justification && !VEX_JUSTIFICATIONS.has(justification)) {
        return res.status(400).json({ error: 'invalid justification value' });
    }
    if (impact_statement !== undefined && (typeof impact_statement !== 'string' || impact_statement.length > 2000)) {
        return res.status(400).json({ error: 'impact_statement must be a string of 2000 characters or fewer' });
    }

    try {
        const owned = await componentsRepo.verifyOwnership(db, req.org.id, component_id);
        if (!owned) return res.status(404).json({ error: 'Component not found' });

        const statement = await vexRepo.upsertStatement(
            db, req.org.id, component_id, osv_id, status, justification, impact_statement
        );
        res.status(201).json(statement);
    } catch (err) {
        console.error('[vex:post]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.get('/api/v1/vex', requireScope('sbom:read'), async (req, res) => {
    const { osv_id, component_id } = req.query;
    if (osv_id !== undefined && (typeof osv_id !== 'string' || osv_id.length > 200)) {
        return res.status(400).json({ error: 'osv_id must be a single value of 200 characters or fewer' });
    }
    if (component_id !== undefined && (typeof component_id !== 'string' || !UUID_RE.test(component_id))) {
        return res.status(400).json({ error: 'component_id must be a UUID string' });
    }
    const page = parsePage(req.query);
    if (!page) return res.status(400).json(PAGE_ERROR);
    try {
        const { rows: statements, next_offset } = pageOf(await vexRepo.listStatements(db, req.org.id, {
            osvId: osv_id, componentId: component_id, ...page,
        }), page);
        res.json({ statements, next_offset });
    } catch (err) {
        console.error('[vex:get]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

router.delete('/api/v1/vex/:id', requireScope('org:admin'), async (req, res) => {
    try {
        const deleted = await vexRepo.deleteStatement(db, req.org.id, req.params.id);
        if (!deleted) return res.status(404).json({ error: 'VEX statement not found' });
        res.status(204).end();
    } catch (err) {
        console.error('[vex:delete]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

module.exports = router;
