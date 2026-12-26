'use strict';
const { createSession, sessionCookieHeader, createLoginToken } = require('../services/sessionService');

function esc(s) {
    return String(s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

const crypto  = require('crypto');
const express = require('express');
const db      = require('../db');
const { sendEmail }                         = require('../services/emailService');
const { hashApiKey, generateApiKey }        = require('../middleware/auth');
const { registerLimiter, resendKeyLimiter, pageLimiter } = require('../middleware/rateLimits');
const { confirmCookie, confirmMatches } = require('../services/confirmCookie');
const orgsRepo = require('../repositories/orgsRepo');
const keysRepo = require('../repositories/keysRepo');

const router = express.Router();

// Links in emails must point at this deployment, not the hosted service.
const APP_URL = process.env.APP_URL || 'https://api.sbomix.com';

const CONFIRM_COOKIE = 'sbomix_verify';

const page = (title, body) =>
    `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} | SBOMix</title>` +
    `<style>*{box-sizing:border-box}body{background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}` +
    `.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:40px;max-width:560px;width:100%}` +
    `h1{font-size:22px;margin:0 0 12px}p{color:#8b949e;margin:0 0 16px}` +
    `.key{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:14px;font-family:monospace;font-size:13px;word-break:break-all;color:#3fb950;margin-bottom:6px;cursor:pointer;user-select:all}` +
    `.btn{display:inline-block;background:#238636;color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;font-weight:600;font-size:14px}` +
    `button.btn{border:0;cursor:pointer}button.btn:focus-visible{outline:2px solid #58a6ff;outline-offset:2px}` +
    `.warn{font-size:12px;color:#f0883e}a{color:#58a6ff}</style></head>` +
    `<body><div class="card">${body}</div></body></html>`;

function linkExpired(res) {
    res.status(410).send(page('Link expired',
        '<h1>Link expired</h1><p>This verification link has expired or already been used.</p>' +
        '<p>If you already created your account, <a href="/login">sign in</a>. Otherwise <a href="/register">register again</a>.</p>'));
}

// Shared by both /verify routes: the pending sign-up for this token, or null
// once a page saying why not has been sent.
async function findPending(res, token) {
    // These pages hold the token or a new API key.
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) {
        res.status(400).send(page('Invalid link', '<h1>Invalid link</h1><p>This verification link is missing or malformed.</p>'));
        return null;
    }
    // Stored as an HMAC (same as API keys and login tokens), so a database
    // leak does not hand out working links.
    const tokenHash = hashApiKey(token);
    const verification = await orgsRepo.findEmailVerification(db, tokenHash);
    if (!verification) {
        linkExpired(res);
        return null;
    }
    if (await orgsRepo.findByEmail(db, verification.email)) {
        res.send(page('Already verified',
            '<h1>Already verified</h1><p>This email was already verified. If you need an API key, ' +
            'create one in the dashboard.</p><br><a href="/dashboard" class="btn">Go to dashboard</a>'));
        return null;
    }
    return { ...verification, tokenHash };
}

function verifyFailed(res, err) {
    console.error('[verify]', err.message);
    res.status(500).send(page('Error',
        '<h1>Something went wrong</h1><p>Please try registering again.</p><a href="/register">← Register</a>'));
}

// GET /verify?token=... shows a confirm page and changes nothing. Mail scanners
// open links, and used to use this one up before its owner clicked it.
router.get('/verify', pageLimiter, async (req, res) => {
    const { token } = req.query;
    try {
        const pending = await findPending(res, token);
        if (!pending) return;

        const nonce = crypto.randomBytes(16).toString('hex');
        res.setHeader('Set-Cookie', confirmCookie(CONFIRM_COOKIE, '/verify', nonce, 15 * 60));
        // replaceState takes the token out of the address bar and history. The
        // button is disabled on submit because a second post finds the link used.
        res.send(page('Confirm your email',
            `<h1>Confirm your email</h1>` +
            `<p>This creates the <strong style="color:#e6edf3">${esc(pending.org_name)}</strong> account for <strong style="color:#e6edf3">${esc(pending.email)}</strong> and shows your API key.</p>` +
            `<p>Continue only if you signed up for SBOMix. If someone sent you this link, close this page.</p>` +
            `<form method="post" action="/verify" id="confirm">` +
            `<input type="hidden" name="token" value="${token}">` +
            `<input type="hidden" name="confirm" value="${nonce}">` +
            `<button type="submit" class="btn">Create account</button></form>` +
            `<script src="/js/verify.js"></script>`
        ));
    } catch (err) {
        verifyFailed(res, err);
    }
});

// POST /verify is the confirm page's button: create the org and sign in.
router.post('/verify', pageLimiter, express.urlencoded({ extended: false, limit: '1kb' }), async (req, res) => {
    try {
        if (!confirmMatches(req, CONFIRM_COOKIE)) {
            return res.status(400).send(page('Not confirmed',
                '<h1>Not confirmed</h1><p>This page was open too long, or your browser blocked its cookie. ' +
                'Open the link in your email again; it still works.</p>'));
        }
        const pending = await findPending(res, req.body.token);
        if (!pending) return;

        const apiKey  = generateApiKey();
        const keyHash = hashApiKey(apiKey);
        const created = await db.tx(async (client) => {
            const link = await orgsRepo.consumeEmailVerification(client, pending.tokenHash);
            if (!link) return null;
            const newOrg = await orgsRepo.createOrg(client, link.org_name, link.email, keyHash);
            // Listed in api_keys too, so the owner can see and revoke it.
            await keysRepo.createKey(client, newOrg.id, 'initial', keyHash, ['org:admin']);
            return { orgId: newOrg.id, email: link.email, org_name: link.org_name };
        });
        if (!created) return linkExpired(res);
        const { orgId, email, org_name } = created;
        // createSession runs after the transaction commits: dashboard_sessions has a
        // FK to organizations, so the org must be visible to the connection pool first.
        const sessionToken = await createSession(orgId);
        res.setHeader('Set-Cookie', [sessionCookieHeader(sessionToken), confirmCookie(CONFIRM_COOKIE, '/verify', '', 0)]);

        // Not awaited: the key is only on the page below, so slow or failed mail must not hold it up.
        sendEmail({
            to: email,
            subject: 'Welcome to SBOMix',
            html: `
<!DOCTYPE html><html><body style="background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:40px;max-width:560px;margin:0 auto">
<h1 style="font-size:22px;font-weight:700;margin-bottom:6px">Welcome to <span style="color:#3fb950">SBOMix</span></h1>
<p style="color:#8b949e;margin-bottom:28px">Your org <strong style="color:#e6edf3">${esc(org_name)}</strong> is ready.</p>
<p style="margin-bottom:28px">Your API key was shown when you confirmed your email. If you didn't save it, create a new one under API Keys in the <a href="${APP_URL}/dashboard" style="color:#58a6ff">dashboard</a>.</p>
<h2 style="font-size:15px;font-weight:600;margin-bottom:12px">Quick start</h2>
<pre style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;font-size:12px;overflow-x:auto;color:#e6edf3">npm install -g sbomix
# Scan locally and push to dashboard via GitHub Action
# See: https://api.sbomix.com/docs#scan-modes

# Or scan manually:
npx sbomix owner/repo
# then view results at https://api.sbomix.com/dashboard</pre>
<p style="margin-top:28px;color:#8b949e;font-size:13px">Need help? Reply to this email or visit <a href="https://sbomix.com" style="color:#58a6ff">sbomix.com</a>.</p>
</body></html>`,
        }).catch((err) => console.error('[verify] welcome email:', err.message));

        return res.send(page('Email verified',
            `<h1 style="color:#3fb950">✓ Email verified!</h1>` +
            `<p>Welcome, <strong style="color:#e6edf3">${esc(org_name)}</strong>. Your API key is below.</p>` +
            `<p style="color:#e6edf3;font-weight:600;margin-bottom:8px">Your API key</p>` +
            `<div class="key" id="key" title="Click to copy">${apiKey}</div>` +
            `<p class="warn" style="margin-bottom:24px">⚠ Save this key — it won't be shown again after you leave this page.</p>` +
            `<a href="/dashboard" class="btn">Open dashboard</a>` +
            `<script src="/js/verified.js"></script>`
        ));
    } catch (err) {
        verifyFailed(res, err);
    }
});

router.post('/api/v1/register', registerLimiter, async (req, res) => {
    const { email, orgName } = req.body;

    if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        return res.status(400).json({ error: 'A valid email address is required' });
    }
    if (!orgName || typeof orgName !== 'string' || !orgName.trim()) {
        return res.status(400).json({ error: 'orgName is required' });
    }
    if (orgName.trim().length > 100) {
        return res.status(400).json({ error: 'orgName must be 100 characters or fewer' });
    }

    const cleanEmail   = email.trim().toLowerCase();
    const cleanOrgName = orgName.trim();

    try {
        const existing = await orgsRepo.findByEmail(db, cleanEmail);
        if (existing) {
            return res.json({ message: 'Check your email for a verification link.' });
        }

        const token     = crypto.randomBytes(32).toString('hex');
        const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
        await orgsRepo.upsertEmailVerification(db, cleanEmail, cleanOrgName, hashApiKey(token), expiresAt);

        const verifyUrl = `${APP_URL}/verify?token=${token}`;
        // Not awaited: the answer must not take longer for a new address.
        sendEmail({
            to: cleanEmail,
            subject: 'Verify your SBOMix email',
            html: `
<!DOCTYPE html><html><body style="background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:40px;max-width:560px;margin:0 auto">
<h1 style="font-size:22px;font-weight:700;margin-bottom:6px">Verify your <span style="color:#3fb950">SBOMix</span> email</h1>
<p style="color:#8b949e;margin-bottom:28px">Open this link to activate <strong style="color:#e6edf3">${esc(cleanOrgName)}</strong>. This link expires in 24 hours.</p>
<a href="${verifyUrl}" style="display:inline-block;background:#238636;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;font-size:15px;margin-bottom:28px">Verify email &amp; get API key</a>
<p style="color:#8b949e;font-size:12px;margin-bottom:4px">Or copy this URL into your browser:</p>
<div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:12px;font-family:monospace;font-size:11px;word-break:break-all;color:#58a6ff">${verifyUrl}</div>
<p style="margin-top:28px;color:#8b949e;font-size:12px">If you didn't sign up for SBOMix, you can safely ignore this email.</p>
</body></html>`,
        }).catch((err) => console.error('[register] email:', err.message));

        res.json({ message: 'Check your email for a verification link.' });
    } catch (err) {
        console.error('[register]', err.message);
        res.status(500).json({ error: 'Registration failed — please try again' });
    }
});

// Key recovery sends a one-time sign-in link, not a key (S-17). It used to
// create a new org:admin key on every request, so anyone who knew an owner's
// email could fill that org's key list. The owner signs in and creates a key
// in the dashboard.
router.post('/api/v1/resend-key', resendKeyLimiter, async (req, res) => {
    const { email } = req.body;

    if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        return res.status(400).json({ error: 'A valid email address is required' });
    }

    const cleanEmail = email.trim().toLowerCase();

    try {
        const org = await orgsRepo.findByEmail(db, cleanEmail);

        if (org) {
            const token    = await createLoginToken(org.id);
            const loginUrl = `${APP_URL}/auth?token=${token}`;

            // Not awaited: the answer must not take longer for a registered address.
            sendEmail({
                to: cleanEmail,
                subject: 'Sign in to SBOMix to get a new API key',
                html: `
<!DOCTYPE html><html><body style="background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:40px;max-width:560px;margin:0 auto">
<h1 style="font-size:22px;font-weight:700;margin-bottom:6px"><span style="color:#3fb950">SBOMix</span> API key recovery</h1>
<p style="color:#8b949e;margin-bottom:28px">Sign in to <strong style="color:#e6edf3">${esc(org.name)}</strong>, then create a new key under API keys in the dashboard. This link expires in 15 minutes and works once.</p>
<a href="${loginUrl}" style="display:inline-block;background:#238636;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;font-size:15px;margin-bottom:28px">Sign in to dashboard</a>
<p style="color:#8b949e;font-size:13px">If you didn't ask for this, ignore it. Nothing has changed on your account, and your existing keys still work.</p>
<p style="color:#484f58;font-size:11px;margin-top:8px">Link: ${loginUrl}</p>
</body></html>`,
            }).catch((err) => console.error('[resend-key] email:', err.message));
        }

        res.json({ message: 'If that email is registered, a sign-in link is on its way (valid 15 minutes).' });
    } catch (err) {
        console.error('[resend-key]', err.message);
        res.status(500).json({ error: 'Request failed, please try again' });
    }
});

module.exports = router;
