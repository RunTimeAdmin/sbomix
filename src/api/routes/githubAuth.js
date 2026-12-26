'use strict';

const crypto  = require('crypto');
const express = require('express');
const db      = require('../db');
const { generateApiKey, hashApiKey } = require('../middleware/auth');
const { createSession, sessionCookieHeader } = require('../services/sessionService');
const { sendEmail } = require('../services/emailService');
const { pageLimiter } = require('../middleware/rateLimits');

const router = express.Router();

const CLIENT_ID     = process.env.GITHUB_CLIENT_ID;
const CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET;
const APP_URL       = process.env.APP_URL || 'https://api.sbomix.com';
const CALLBACK_URL  = `${APP_URL}/auth/github/callback`;

// The state is set in a cookie at /auth/github and must come back from the same
// browser. Without that, a callback URL the attacker started (their code, their
// state) signs the victim into the attacker's org (login CSRF). The cookie is the
// only copy: the server keeps nothing per visitor, so repeated visits cost no
// memory. GitHub accepts each code once, so an old callback URL can't be replayed.
const STATE_COOKIE = 'sbomix_gh_state';
const STATE_MAX_AGE = 10 * 60;   // seconds

function stateCookie(value, maxAge) {
    const secure = process.env.NODE_ENV !== 'development' ? '; Secure' : '';
    return `${STATE_COOKIE}=${value}; HttpOnly; SameSite=Lax; Path=/auth/github; Max-Age=${maxAge}${secure}`;
}

function cookieState(req) {
    const m = (req.headers.cookie || '').match(/(?:^|;\s*)sbomix_gh_state=([0-9a-f]{32})(?:;|$)/);
    return m ? m[1] : null;
}

// GET /auth/github — kick off OAuth flow
router.get('/auth/github', (_req, res) => {
    if (!CLIENT_ID) return res.redirect('/login?error=github_not_configured');
    const url = new URL('https://github.com/login/oauth/authorize');
    url.searchParams.set('client_id',    CLIENT_ID);
    url.searchParams.set('redirect_uri', CALLBACK_URL);
    url.searchParams.set('scope',        'read:user user:email');
    const state = crypto.randomBytes(16).toString('hex');
    url.searchParams.set('state',        state);
    res.setHeader('Set-Cookie', stateCookie(state, STATE_MAX_AGE));
    res.redirect(url.toString());
});

// GET /auth/github/callback — exchange code, find-or-create org, set session
router.get('/auth/github/callback', pageLimiter, async (req, res) => {
    const { code, state, error } = req.query;
    const sameBrowser = typeof state === 'string' && state === cookieState(req);
    res.setHeader('Set-Cookie', stateCookie('', 0));

    if (error || typeof code !== 'string' || !sameBrowser) {
        return res.redirect(error === 'access_denied'
            ? '/login'
            : '/login?error=invalid');
    }

    try {
        // Exchange code for access token
        const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
            method:  'POST',
            headers: { 'Accept': 'application/json', 'Content-Type': 'application/json' },
            body:    JSON.stringify({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code, redirect_uri: CALLBACK_URL }),
            signal:  AbortSignal.timeout(10_000),
        });
        const tokenData = await tokenRes.json();
        if (!tokenData.access_token) {
            console.error('[github-auth] no access_token:', tokenData);
            return res.redirect('/login?error=github_token');
        }

        const ghHeaders = {
            'Authorization': `Bearer ${tokenData.access_token}`,
            'Accept':        'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
        };

        // Fetch profile and emails in parallel
        const [userRes, emailsRes] = await Promise.all([
            fetch('https://api.github.com/user',        { headers: ghHeaders, signal: AbortSignal.timeout(10_000) }),
            fetch('https://api.github.com/user/emails', { headers: ghHeaders, signal: AbortSignal.timeout(10_000) }),
        ]);
        const [ghUser, ghEmails] = await Promise.all([userRes.json(), emailsRes.json()]);

        // A failed /user call (rate limit, outage) has no id. String(undefined)
        // would match any other org stored under github_id 'undefined'.
        if (!userRes.ok || !Number.isSafeInteger(ghUser.id) || ghUser.id <= 0) {
            console.error('[github-auth] /user failed:', userRes.status);
            return res.redirect('/login?error=github_user');
        }

        const githubId    = String(ghUser.id);
        const githubLogin = ghUser.login || 'github-user';
        const emails      = Array.isArray(ghEmails) ? ghEmails : [];
        const primary     = emails.find(e => e.primary && e.verified)
                         || emails.find(e => e.verified)
                         || null;
        // Only a verified address from /user/emails may link to an existing org.
        // ghUser.email is the public profile email, which GitHub does not verify.
        // Lowercase, like sign-up and email sign-in, or it would miss the org.
        const email       = primary?.email?.trim().toLowerCase() || null;

        // find-or-create org, then set session
        const { orgId, isNew } = await db.tx(async (client) => {
            // 1. Returning GitHub user
            {
                const { rows } = await client.query(
                    'SELECT id FROM organizations WHERE github_id = $1',
                    [githubId],
                );
                if (rows.length) return { orgId: rows[0].id, isNew: false };
            }

            // 2. Existing email account: bind github_id, unless the org already has
            // another GitHub account. Its owner can still sign in by email.
            if (email) {
                const { rows } = await client.query(
                    'SELECT id FROM organizations WHERE email = $1',
                    [email],
                );
                if (rows.length) {
                    const { rows: bound } = await client.query(
                        'UPDATE organizations SET github_id = $1 WHERE id = $2 AND github_id IS NULL RETURNING id',
                        [githubId, rows[0].id],
                    );
                    return { orgId: bound[0]?.id || null, isNew: false };
                }
            }

            // 3. New org. The column needs a unique value, so it gets the hash of a
            // key nobody has; the owner creates the first real key in the dashboard.
            const orgName = githubLogin;
            const { rows } = await client.query(
                `INSERT INTO organizations (name, email, api_key, github_id, plan, trial_ends_at)
                 VALUES ($1, $2, $3, $4, 'trial', NOW() + interval '14 days')
                 RETURNING id`,
                [orgName, email, hashApiKey(generateApiKey()), githubId],
            );
            return { orgId: rows[0].id, isNew: true };
        });
        if (!orgId) return res.redirect('/login?error=account_conflict');

        // Best effort, don't block the redirect
        if (isNew && email) {
            sendEmail({
                to:      email,
                subject: 'Welcome to SBOMix',
                html: `
<!DOCTYPE html><html><body style="background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:40px;max-width:560px;margin:0 auto">
<h1 style="font-size:22px;font-weight:700;margin-bottom:6px">Welcome to <span style="color:#3fb950">SBOMix</span></h1>
<p style="color:#8b949e;margin-bottom:28px">You signed in with GitHub and your account is ready. To upload SBOMs, create an API key under API Keys in the dashboard.</p>
<p><a href="${APP_URL}/dashboard" style="background:#238636;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600">Open dashboard</a></p>
</body></html>`,
            }).catch(() => {});
        }

        const sessionToken = await createSession(orgId);
        res.setHeader('Set-Cookie', sessionCookieHeader(sessionToken));
        res.setHeader('Referrer-Policy', 'no-referrer');
        // Strip GitHub params from URL before landing on dashboard
        res.send(
            '<!DOCTYPE html><html><head><meta charset="utf-8">' +
            '<script src="/js/github-done.js"></script>' +
            '</head><body></body></html>',
        );
    } catch (err) {
        console.error('[github-auth]', err.message);
        res.redirect('/login?error=server');
    }
});

module.exports = router;
