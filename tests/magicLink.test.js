'use strict';

// Magic-link sign-in needs a click on a same-site confirm page (S-10).
// db.query is stubbed, so no database is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const db  = require('../src/api/db');
const app = require('../src/api/app');

const TOKEN = 'a'.repeat(40);
let server, base, live, queries;

before(async () => {
    db.query = async (sql) => {
        queries.push(sql);
        if (/FROM login_tokens t/.test(sql)) return { rows: live ? [{ org_name: 'Acme <script>x</script>' }] : [] };
        if (/DELETE FROM login_tokens/.test(sql)) {
            const rows = live ? [{ org_id: 'org_1' }] : [];
            live = false;
            return { rows };
        }
        return { rows: [] };
    };
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { live = true; queries = []; });

const used    = () => queries.some((q) => /DELETE FROM login_tokens/.test(q));
const session = () => queries.some((q) => /INSERT INTO dashboard_sessions/.test(q));

async function openLink() {
    const r = await fetch(`${base}/auth?token=${TOKEN}`, { redirect: 'manual' });
    const html = await r.text();
    const cookie = r.headers.get('set-cookie') || '';
    return { r, html, cookie, nonce: (html.match(/name="confirm" value="([0-9a-f]{32})"/) || [])[1] };
}

function confirm(fields, cookie) {
    return fetch(`${base}/auth`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...(cookie ? { cookie } : {}) },
        body: new URLSearchParams(fields).toString(),
    });
}

test('opening the link shows a confirm page and does not sign in or use the token', async () => {
    const { r, html, cookie, nonce } = await openLink();
    assert.strictEqual(r.status, 200);
    assert.match(html, /<form method="post" action="\/auth">/);
    assert.match(html, /Acme &lt;script&gt;x&lt;\/script&gt;/, 'org name escaped');
    assert.match(html, /<script src="\/js\/auth\.js"><\/script>/, 'token leaves the address bar');
    assert.ok(nonce, 'form carries the confirm value');
    assert.match(cookie, new RegExp(`^__Host-sbomix_login=${nonce}; HttpOnly; Secure; SameSite=Strict; Max-Age=900; Path=/$`));
    assert.doesNotMatch(cookie, /sbomix_session/);
    assert.ok(!used() && !session());
});

test('a post without the confirm cookie (another site\'s form) does not sign in', async () => {
    const { nonce } = await openLink();
    queries = [];
    const r = await confirm({ token: TOKEN, confirm: nonce });
    assert.strictEqual(r.status, 303);
    assert.strictEqual(r.headers.get('location'), '/login?error=invalid');
    assert.doesNotMatch(r.headers.get('set-cookie') || '', /sbomix_session/);
    assert.ok(!used() && !session(), 'token left unused');
});

test('a post whose confirm value does not match the cookie does not sign in', async () => {
    const { nonce } = await openLink();
    queries = [];
    const r = await confirm({ token: TOKEN, confirm: 'b'.repeat(32) }, `__Host-sbomix_login=${nonce}`);
    assert.strictEqual(r.headers.get('location'), '/login?error=invalid');
    assert.ok(!used() && !session());
});

test('the click from the confirm page signs in and clears the confirm cookie', async () => {
    const { nonce } = await openLink();
    const r = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_login=${nonce}`);
    assert.strictEqual(r.status, 303);
    assert.strictEqual(r.headers.get('location'), '/dashboard');
    const cookies = r.headers.getSetCookie();
    assert.ok(cookies.some((c) => /^__Host-sbomix_session=[0-9a-f]{64}; HttpOnly; Secure; SameSite=Strict; Max-Age=86400; Path=\/$/.test(c)));
    assert.ok(cookies.some((c) => /^__Host-sbomix_login=; .*Max-Age=0/.test(c)));
    assert.ok(used() && session());

    const again = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_login=${nonce}`);
    assert.strictEqual(again.headers.get('location'), '/login?error=expired', 'one use only');
});

test('an expired or unknown link goes back to the login page', async () => {
    live = false;
    const r = await fetch(`${base}/auth?token=${TOKEN}`, { redirect: 'manual' });
    assert.strictEqual(r.headers.get('location'), '/login?error=expired');
    const bad = await fetch(`${base}/auth?token=not-a-token`, { redirect: 'manual' });
    assert.strictEqual(bad.headers.get('location'), '/login?error=invalid');
});
