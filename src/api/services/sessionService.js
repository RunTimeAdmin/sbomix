'use strict';

const crypto = require('crypto');
const db     = require('../db');
const { setCookie, readCookie } = require('./cookies');

const SESSION_TTL_MS   = 24 * 60 * 60 * 1000; // 24h
const LOGIN_TOKEN_TTL_MS =      15 * 60 * 1000; // 15min
const SESSION_COOKIE   = 'sbomix_session';

function hmac(token) {
    return crypto.createHmac('sha256', process.env.HMAC_SECRET).update(token).digest('hex');
}

function sessionCookieHeader(token) {
    return setCookie(SESSION_COOKIE, token, SESSION_TTL_MS / 1000);
}

function clearCookieHeader() {
    return setCookie(SESSION_COOKIE, '', 0);
}

async function createLoginToken(orgId) {
    // Delete any existing unexpired token for this org so re-requests work cleanly
    await db.query(
        'DELETE FROM login_tokens WHERE org_id = $1',
        [orgId]
    );
    const token     = crypto.randomBytes(20).toString('hex');
    const expiresAt = new Date(Date.now() + LOGIN_TOKEN_TTL_MS);
    await db.query(
        `INSERT INTO login_tokens (org_id, token_hash, expires_at)
         VALUES ($1, $2, $3)`,
        [orgId, hmac(token), expiresAt]
    );
    return token;
}

// Looks a login token up without using it, for the confirm page.
async function peekLoginToken(token) {
    const { rows } = await db.query(
        `SELECT o.name AS org_name FROM login_tokens t
         JOIN organizations o ON o.id = t.org_id
         WHERE t.token_hash = $1 AND t.expires_at > NOW()`,
        [hmac(token)]
    );
    return rows[0] || null;
}

async function validateLoginToken(token) {
    // Atomic DELETE … RETURNING: one-time use
    const { rows } = await db.query(
        `DELETE FROM login_tokens
         WHERE token_hash = $1 AND expires_at > NOW()
         RETURNING org_id`,
        [hmac(token)]
    );
    return rows[0]?.org_id || null;
}

async function createSession(orgId) {
    const token     = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await db.query(
        `INSERT INTO dashboard_sessions (org_id, token_hash, expires_at)
         VALUES ($1, $2, $3)`,
        [orgId, hmac(token), expiresAt]
    );
    return token;
}

async function validateSession(cookieHeader) {
    const token = readCookie(cookieHeader, SESSION_COOKIE);
    if (!token) return null;
    const { rows } = await db.query(
        `SELECT org_id FROM dashboard_sessions
         WHERE token_hash = $1 AND expires_at > NOW()`,
        [hmac(token)]
    );
    return rows[0]?.org_id || null;
}

// Validate the session cookie and return the org row in a single round trip.
// Used by the auth middleware so the hot dashboard path does one query, not two.
async function validateSessionWithOrg(cookieHeader) {
    const token = readCookie(cookieHeader, SESSION_COOKIE);
    if (!token) return null;
    const { rows } = await db.query(
        `SELECT o.id, o.name
         FROM dashboard_sessions s
         JOIN organizations o ON o.id = s.org_id
         WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
        [hmac(token)]
    );
    return rows[0] || null;
}

async function deleteSession(cookieHeader) {
    const token = readCookie(cookieHeader, SESSION_COOKIE);
    if (!token) return;
    await db.query(
        'DELETE FROM dashboard_sessions WHERE token_hash = $1',
        [hmac(token)]
    );
}


async function cleanupExpiredSessions() {
    try {
        const { rowCount: lt } = await db.query(
            `DELETE FROM login_tokens WHERE expires_at < NOW()`
        );
        const { rowCount: ds } = await db.query(
            `DELETE FROM dashboard_sessions WHERE expires_at < NOW()`
        );
        if (lt + ds > 0) {
            console.log(`[sessions] cleaned up ${lt} expired login token(s), ${ds} expired session(s)`);
        }
    } catch (err) {
        console.error('[sessions/cleanup]', err.message);
    }
}

function startSessionCleanup() {
    cleanupExpiredSessions();
    const timer = setInterval(cleanupExpiredSessions, 60 * 60 * 1000); // 1h
    if (timer.unref) timer.unref();
}

module.exports = {
    sessionCookieHeader,
    clearCookieHeader,
    createLoginToken,
    peekLoginToken,
    validateLoginToken,
    createSession,
    validateSession,
    validateSessionWithOrg,
    deleteSession,
    startSessionCleanup,
};
