'use strict';

const crypto  = require('crypto');
const express = require('express');
const db      = require('../db');
const { sendEmail, esc } = require('../services/emailService');
const { loginLimiter, authLimiter } = require('../middleware/rateLimits');
const {
    parseCookie, createLoginToken, peekLoginToken, validateLoginToken,
    createSession, deleteSession,
    sessionCookieHeader, clearCookieHeader,
} = require('../services/sessionService');

const router = express.Router();

// POST /api/v1/login — send magic link
router.post('/api/v1/login', loginLimiter, async (req, res) => {
    const email = (req.body?.email || '').trim().toLowerCase().slice(0, 254);
    if (!email) return res.status(400).json({ error: 'email is required' });

    // Always return the same message to prevent email enumeration
    const ok = { message: 'If that email is registered, a login link is on its way (valid 15 minutes).' };

    try {
        const { rows } = await db.query(
            'SELECT id FROM organizations WHERE email = $1',
            [email]
        );
        if (!rows.length) return res.json(ok);

        const token    = await createLoginToken(rows[0].id);
        const appUrl   = process.env.APP_URL || 'https://api.sbomix.com';
        const loginUrl = `${appUrl}/auth?token=${token}`;

        await sendEmail({
            to:      email,
            subject: 'Your SBOMix login link',
            html: `
<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#e6edf3;padding:40px 20px;max-width:520px;margin:0 auto">
  <img src="${appUrl}/sbomix-logo.png" alt="SBOMix" style="height:32px;margin-bottom:28px" onerror="this.style.display='none'">
  <h2 style="margin:0 0 8px;font-size:22px">Sign in to SBOMix</h2>
  <p style="color:#8b949e;margin:0 0 28px">Click the button below to sign in. This link expires in 15 minutes and can only be used once.</p>
  <a href="${loginUrl}" style="display:inline-block;background:#238636;color:#fff;padding:12px 24px;border-radius:6px;font-weight:600;text-decoration:none;font-size:15px">Sign in to dashboard</a>
  <p style="color:#8b949e;font-size:12px;margin-top:24px">If you didn't request this, you can safely ignore it. Your account has not been accessed.</p>
  <p style="color:#484f58;font-size:11px;margin-top:8px">Link: ${loginUrl}</p>
</div>`,
        });

        res.json(ok);
    } catch (err) {
        console.error('[session/login]', err.message);
        res.status(500).json({ error: 'Internal server error' });
    }
});

// A magic link only shows a confirm page; signing in needs the click (S-10).
// Otherwise anyone could send a victim their own link and sign them into the
// sender's org, where the CI keys the victim then creates would report.
// The page sets a SameSite=Strict cookie and repeats its value in the form. A
// form posted from another site does not carry that cookie, so it cannot sign
// anyone in.
const CONFIRM_COOKIE = 'sbomix_login';

function confirmCookie(value, maxAge) {
    const secure = process.env.NODE_ENV !== 'development' ? '; Secure' : '';
    return `${CONFIRM_COOKIE}=${value}; HttpOnly; SameSite=Strict; Path=/auth; Max-Age=${maxAge}${secure}`;
}

function validToken(token) {
    return typeof token === 'string' && /^[0-9a-f]{40}$/.test(token);
}

// GET /auth?token=... — confirm page; does not use the token
router.get('/auth', authLimiter, async (req, res) => {
    const { token } = req.query;
    if (!validToken(token)) return res.redirect('/login?error=invalid');
    try {
        const found = await peekLoginToken(token);
        if (!found) return res.redirect('/login?error=expired');

        const nonce = crypto.randomBytes(16).toString('hex');
        res.setHeader('Set-Cookie', confirmCookie(nonce, 15 * 60));
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Cache-Control', 'no-store');
        // replaceState takes the token out of the address bar and history.
        res.send(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to SBOMix</title>
<script>history.replaceState(null,"","/auth");</script>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:64px 20px}
main{max-width:420px;margin:0 auto}
h1{font-size:22px;margin:0 0 12px}
p{color:#8b949e;line-height:1.5;margin:0 0 16px}
strong{color:#e6edf3}
button{background:#238636;color:#fff;border:0;border-radius:6px;padding:12px 24px;font-size:15px;font-weight:600;cursor:pointer}
button:focus-visible{outline:2px solid #58a6ff;outline-offset:2px}
</style></head><body><main>
<h1>Sign in to SBOMix</h1>
<p>This link signs you in to the <strong>${esc(found.org_name)}</strong> account.</p>
<p>Continue only if you asked for this link. If someone sent it to you, close this page.</p>
<form method="post" action="/auth">
<input type="hidden" name="token" value="${token}">
<input type="hidden" name="confirm" value="${nonce}">
<button type="submit">Sign in</button>
</form>
</main></body></html>`);
    } catch (err) {
        console.error('[session/auth]', err.message);
        res.redirect('/login?error=server');
    }
});

// POST /auth — the confirm page's button: use the token, start the session
router.post('/auth', authLimiter, express.urlencoded({ extended: false, limit: '1kb' }), async (req, res) => {
    const { token, confirm } = req.body || {};
    const cookie = parseCookie(req.headers.cookie, CONFIRM_COOKIE);
    if (!validToken(token) || typeof confirm !== 'string' || !cookie
        || confirm.length !== cookie.length
        || !crypto.timingSafeEqual(Buffer.from(confirm), Buffer.from(cookie))) {
        return res.redirect(303, '/login?error=invalid');
    }
    try {
        const orgId = await validateLoginToken(token);
        if (!orgId) return res.redirect(303, '/login?error=expired');

        const sessionToken = await createSession(orgId);
        res.setHeader('Set-Cookie', [sessionCookieHeader(sessionToken), confirmCookie('', 0)]);
        res.redirect(303, '/dashboard');
    } catch (err) {
        console.error('[session/auth]', err.message);
        res.redirect(303, '/login?error=server');
    }
});

// DELETE /api/v1/session — logout
router.delete('/api/v1/session', async (req, res) => {
    try { await deleteSession(req.headers.cookie); } catch { /* best effort */ }
    res.setHeader('Set-Cookie', clearCookieHeader());
    res.json({ ok: true });
});

module.exports = router;
