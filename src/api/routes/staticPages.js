'use strict';
const { validateSession } = require('../services/sessionService');

const express = require('express');
const path    = require('path');
const db      = require('../db');

const router  = express.Router();
const PAGES   = path.join(__dirname, '..');

router.get('/',        (_req, res) => res.redirect('/register'));
router.get('/login', (_req, res) => res.sendFile(path.join(PAGES, 'login.html')));

// The dashboard renders org data via innerHTML with manual escaping. A strict
// per-page CSP (no 'unsafe-inline' for scripts) is the backstop if an escape is
// ever missed. All dashboard JS lives in the external /dashboard.js file.
const DASHBOARD_CSP =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; " +
    "frame-src 'none'; base-uri 'none'; form-action 'self'";

// The session cookie is SameSite=Strict, so a browser leaves it out when another
// site opens the dashboard: Stripe after a payment or Manage billing, or a link in
// webmail. This page opens it again from our own origin, which sends the cookie.
// That second request is same-origin, so with no session it goes to /login. The
// link is for a browser where the script did not load.
const DASHBOARD_RETURN = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SBOMix Dashboard</title>' +
    '<script src="/js/dashboard-return.js"></script></head><body><a href="/dashboard">Open the dashboard</a></body></html>';

router.get('/dashboard', async (req, res) => {
    try {
        const orgId = await validateSession(req.headers.cookie);
        if (!orgId) {
            if (req.headers['sec-fetch-site'] !== 'cross-site') return res.redirect('/login');
            res.setHeader('Cache-Control', 'no-store');
            return res.send(DASHBOARD_RETURN);
        }
    } catch {
        return res.redirect('/login');
    }
    res.setHeader('Content-Security-Policy', DASHBOARD_CSP);
    res.sendFile(path.join(PAGES, 'dashboard.html'));
});
router.get('/dashboard.js', (_req, res) => {
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.sendFile(path.join(PAGES, 'dashboard.js'));
});
// Page scripts. No page has an inline script, so the CSP needs no 'unsafe-inline'.
router.use('/js', express.static(path.join(PAGES, 'js'), { index: false, redirect: false }));
router.get('/register',  (_req, res) => res.sendFile(path.join(PAGES, 'register.html')));
router.get('/terms',     (_req, res) => res.sendFile(path.join(PAGES, 'terms.html')));
router.get('/privacy',   (_req, res) => res.sendFile(path.join(PAGES, 'privacy.html')));
// The same two files docs.html pins by hash, and nothing else from that CDN.
const SWAGGER = 'https://unpkg.com/swagger-ui-dist@5.36.0';
router.get('/docs', (_req, res) => {
    res.setHeader('Content-Security-Policy',
        `default-src 'self'; script-src 'self' ${SWAGGER}/swagger-ui-bundle.js; style-src 'self' 'unsafe-inline' ${SWAGGER}/swagger-ui.css; ` +
        "connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; frame-src 'none'"
    );
    res.sendFile(path.join(PAGES, 'docs.html'));
});
router.get('/pricing',   (_req, res) => res.sendFile(path.join(PAGES, 'pricing.html')));
router.get('/why',       (_req, res) => res.sendFile(path.join(PAGES, 'why.html')));
router.get('/health', async (_req, res) => {
    try {
        await db.query('SELECT 1');
        res.json({ ok: true });
    } catch (err) {
        console.error('[health]', err.message);
        res.status(503).json({ ok: false, error: 'database unavailable' });
    }
});

router.get('/.well-known/security.txt', (_req, res) => {
    res.type('text/plain').send(
        'Contact: https://github.com/RunTimeAdmin/sbomix/security/advisories/new\n' +
        'Canonical: https://api.sbomix.com/.well-known/security.txt\n' +
        'Expires: 2027-06-28T00:00:00Z\n' +
        'Preferred-Languages: en\n'
    );
});

router.get('/recover', (_req, res) => {
    res.send(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Recover API Key — SBOMix</title>
<style>*{box-sizing:border-box}body{background:#0d1117;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:40px;max-width:440px;width:100%}
h1{font-size:22px;margin:0 0 6px}p{color:#8b949e;margin:0 0 20px}
input{width:100%;background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px 12px;color:#e6edf3;font-size:14px;outline:none}
input:focus{border-color:#58a6ff}
.btn{width:100%;background:#238636;color:#fff;padding:10px;border-radius:6px;font-weight:600;font-size:14px;border:none;cursor:pointer;margin-top:12px}
.msg{margin-top:14px;padding:10px 14px;border-radius:6px;font-size:13px;display:none}
.ok{background:#1f4722;color:#3fb950;display:block}.err{background:#4a1919;color:#f85149;display:block}
a{color:#58a6ff;text-decoration:none}</style></head>
<body><div class="card">
<h1>Recover API Key</h1>
<p>Enter your registered email. We'll send a sign-in link; create a new key in the dashboard.</p>
<input type="email" id="email" placeholder="you@example.com" autocomplete="email">
<button class="btn" id="btn">Send sign-in link</button>
<div class="msg" id="msg"></div>
<p style="margin-top:24px;font-size:13px"><a href="/register">Create a new account</a> &nbsp;·&nbsp; <a href="/dashboard">Dashboard</a></p>
</div>
<script src="/js/recover.js"></script></body></html>`);
});

module.exports = router;
