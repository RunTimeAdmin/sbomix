'use strict';

const crypto = require('crypto');
const db     = require('../db');

function hashApiKey(key) {
    return crypto.createHmac('sha256', process.env.HMAC_SECRET).update(key).digest('hex');
}

// Second precision, so clients can parse it without fractional seconds.
function isoSeconds(date) {
    return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function generateApiKey() {
    return crypto.randomBytes(32).toString('hex');
}

const lastUsedCache = new Map();
const LAST_USED_TTL = 5 * 60 * 1000;
const LAST_USED_MAX = 10_000; // cap the cache so it can't grow without bound

function maybeUpdateLastUsed(keyHash) {
    const now = Date.now();
    if (now - (lastUsedCache.get(keyHash) || 0) < LAST_USED_TTL) return;
    // Simple bound: once the cache is full, clear it rather than leak memory.
    // Worst case is an extra last_used_at write per key after a flush.
    if (lastUsedCache.size >= LAST_USED_MAX) lastUsedCache.clear();
    lastUsedCache.set(keyHash, now);
    db.query('UPDATE api_keys SET last_used_at = NOW() WHERE key_hash = $1', [keyHash])
        .catch(() => {});
}

// SameSite=Strict still sends the session cookie from any other host under the
// same domain, or another port. So a change made with it must come from our own
// page. Browsers say where a request comes from; one that says nothing isn't a
// browser, and has no cookie it didn't put there itself.
function fromOwnPage(req) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
    const site   = req.headers['sec-fetch-site'];
    const origin = req.headers.origin;
    // 'null' is a sandboxed page, and also what an APP_URL without https:// parses to.
    const ours = [process.env.CORS_ORIGIN, URL.parse(process.env.APP_URL || '')?.origin];
    if (origin && origin !== 'null' && ours.includes(origin)) return true;
    if (site) return site === 'same-origin' || site === 'none';
    if (!origin) return true;
    // Older browsers, and pages served without TLS.
    const host = URL.parse(origin)?.host;
    return !!host && host === req.headers.host;
}

function requireScope(scope) {
    return async (req, res, next) => {
        try {
            // ── Bearer token takes priority (explicit API clients, CLI, Action) ──
            // Checked first so an explicit Authorization header always wins, even
            // in browser environments where a session cookie is also present.
            const header = req.headers.authorization || '';
            const key    = header.startsWith('Bearer ') ? header.slice(7).trim() : null;

            if (key) {
                const keyHash = hashApiKey(key);

                const { rows: keyRows } = await db.query(
                    `SELECT k.org_id, k.scopes, o.name AS org_name, k.expires_at,
                            (k.expires_at IS NOT NULL AND k.expires_at <= NOW()) AS expired
                     FROM api_keys k
                     JOIN organizations o ON o.id = k.org_id
                     WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
                    [keyHash]
                );

                if (keyRows.length) {
                    const { org_id, scopes, org_name, expires_at, expired } = keyRows[0];
                    // An expired key stops here. Its hash is in api_keys, so the
                    // legacy fallback below cannot accept it either.
                    if (expired) {
                        const at = isoSeconds(expires_at);
                        return res.status(401).json({
                            error: `API key expired on ${at.slice(0, 10)}. Create a new key in the dashboard.`,
                            expired_at: at,
                        });
                    }
                    res.setHeader('SBOMix-Key-Expires', expires_at ? isoSeconds(expires_at) : 'never');
                    if (!scopes.includes(scope) && !scopes.includes('org:admin')) {
                        return res.status(403).json({
                            error: `Scope '${scope}' required`,
                            hint: `This key has scopes: ${scopes.join(', ')}`,
                        });
                    }
                    req.org    = { id: org_id, name: org_name };
                    req.scopes = scopes;
                    maybeUpdateLastUsed(keyHash);
                    return next();
                }

                // Legacy org-level key fallback. A hash that api_keys knows about is
                // decided there: if the lookup above missed it, it was revoked.
                const { rows: orgRows } = await db.query(
                    `SELECT o.id, o.name FROM organizations o
                     WHERE o.api_key = $1
                       AND NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.key_hash = $1)`,
                    [keyHash]
                );
                if (orgRows.length) {
                    req.org    = orgRows[0];
                    req.scopes = ['org:admin'];
                    return next();
                }

                return res.status(401).json({ error: 'Invalid API key' });
            }

            // ── Session cookie (dashboard browser requests, no Bearer header) ──
            const { validateSessionWithOrg } = require('../services/sessionService');
            const org = await validateSessionWithOrg(req.headers.cookie);
            if (org) {
                if (!fromOwnPage(req)) {
                    return res.status(403).json({ error: 'This request did not come from the dashboard' });
                }
                req.org    = org;
                req.scopes = ['org:admin'];
                return next();
            }

            return res.status(401).json({ error: 'Missing Authorization header' });
        } catch (err) {
            console.error('[auth]', err.message);
            res.status(500).json({ error: 'Internal server error' });
        }
    };
}

module.exports = { hashApiKey, generateApiKey, requireScope };
