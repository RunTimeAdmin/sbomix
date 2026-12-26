'use strict';

// Opening a sign-up link only shows a confirm page; the account is created by
// the button on it. Mail scanners open links, and used to use them up.
// The repositories, db and mailer are stubbed, so no database is needed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const db           = require('../src/api/db');
const orgsRepo     = require('../src/api/repositories/orgsRepo');
const keysRepo     = require('../src/api/repositories/keysRepo');
const emailService = require('../src/api/services/emailService');

const TOKEN = 'a'.repeat(64);
let server, base, pending, registered, calls, mail, mailFails, mailHangs, lostRace;

// Set before app.js loads the route, which copies sendEmail.
emailService.sendEmail = async (msg) => {
    calls.push('email');
    mail = msg;
    if (mailFails) throw new Error('mail provider down');
    if (mailHangs) await new Promise(() => {});
};
db.query = async (sql) => {
    if (/INSERT INTO dashboard_sessions/.test(sql)) calls.push('session');
    return { rows: [] };
};
db.tx = async (fn) => fn({});
orgsRepo.findEmailVerification   = async () => (pending ? { email: 'a@example.com', org_name: 'Acme <script>x</script>' } : null);
orgsRepo.findByEmail             = async () => (registered ? { id: 'org_1' } : null);
orgsRepo.createOrg               = async () => { calls.push('org'); return { id: 'org_1' }; };
orgsRepo.consumeEmailVerification = async () => {
    calls.push('consume');
    const link = pending && !lostRace ? { email: 'a@example.com', org_name: 'Acme <script>x</script>' } : null;
    pending = false;
    return link;
};
keysRepo.createKey               = async () => { calls.push('key'); };

const app = require('../src/api/app');

before(async () => {
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { pending = true; registered = false; calls = []; mail = null; mailFails = false; mailHangs = false; lostRace = false; });

async function openLink() {
    const r = await fetch(`${base}/verify?token=${TOKEN}`);
    const html = await r.text();
    return {
        r, html,
        cookie: r.headers.get('set-cookie') || '',
        nonce: (html.match(/name="confirm" value="([0-9a-f]{32})"/) || [])[1],
    };
}

function confirm(fields, cookie) {
    return fetch(`${base}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...(cookie ? { cookie } : {}) },
        body: new URLSearchParams(fields).toString(),
    });
}

test('opening the sign-up link, even twice, creates nothing and leaves it usable', async () => {
    await openLink();
    const { r, html, cookie, nonce } = await openLink();
    assert.deepStrictEqual(calls, [], 'no org, key, session or email, and the link is not used');
    assert.strictEqual(r.status, 200);
    assert.match(html, /<form method="post" action="\/verify"/);
    assert.match(html, /Acme &lt;script&gt;x&lt;\/script&gt;/, 'org name escaped');
    assert.match(html, /a@example\.com/);
    assert.match(html, /<script src="\/js\/verify\.js"><\/script>/, 'token leaves the address bar');
    assert.ok(nonce, 'form carries the confirm value');
    assert.match(cookie, new RegExp(`^__Host-sbomix_verify=${nonce}; HttpOnly; Secure; SameSite=Strict; Max-Age=900; Path=/$`));
    assert.strictEqual(r.headers.get('cache-control'), 'no-store');
    assert.strictEqual(r.headers.get('referrer-policy'), 'no-referrer');
});

test('a post without the confirm cookie, or with the wrong value, creates nothing', async () => {
    const { nonce } = await openLink();
    for (const [fields, cookie] of [
        [{ token: TOKEN, confirm: nonce }, null],
        [{ token: TOKEN, confirm: 'b'.repeat(32) }, `__Host-sbomix_verify=${nonce}`],
        [{ token: TOKEN }, `__Host-sbomix_verify=${nonce}`],
        [{ token: TOKEN, confirm: nonce }, `__Host-sbomix_login=${nonce}`],
        [{ token: TOKEN, confirm: nonce }, `sbomix_verify=${nonce}`],
    ]) {
        const r = await confirm(fields, cookie);
        assert.strictEqual(r.status, 400);
        assert.doesNotMatch(r.headers.get('set-cookie') || '', /sbomix_session/);
    }
    assert.deepStrictEqual(calls, []);
    assert.ok(pending, 'the link still works');
});

test('the button creates the org, shows the key and signs in, once', async () => {
    const { nonce } = await openLink();
    const r = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_verify=${nonce}`);
    assert.strictEqual(r.status, 200);
    const html = await r.text();
    assert.match(html, /id="key"[^>]*>[0-9a-f]{64}</);
    assert.match(html, /<script src="\/js\/verified\.js"><\/script>/, 'click to copy');
    assert.strictEqual(r.headers.get('cache-control'), 'no-store');
    assert.deepStrictEqual(calls, ['consume', 'org', 'key', 'session', 'email']);
    const cookies = r.headers.getSetCookie();
    assert.ok(cookies.some((c) => /^__Host-sbomix_session=[0-9a-f]{64}; HttpOnly; Secure; SameSite=Strict/.test(c)));
    assert.ok(cookies.some((c) => /^__Host-sbomix_verify=; .*Max-Age=0/.test(c)));

    const again = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_verify=${nonce}`);
    assert.strictEqual(again.status, 410, 'one use only');
    assert.match(await again.text(), /href="\/login"/, 'a reload of the key page points to sign-in');
});

test('the welcome email carries no API key', async () => {
    const { nonce } = await openLink();
    const r = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_verify=${nonce}`);
    const key = (await r.text()).match(/id="key"[^>]*>([0-9a-f]{64})</)[1];
    assert.ok(!mail.html.includes(key));
    assert.doesNotMatch(mail.html, /[0-9a-f]{64}/);
});

test('failed or stuck mail still shows the key, since the page is the only place it appears', { timeout: 10_000 }, async () => {
    for (const how of ['fails', 'hangs']) {
        pending = true;
        mailFails = how === 'fails';
        mailHangs = how === 'hangs';
        const { nonce } = await openLink();
        const r = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_verify=${nonce}`);
        assert.strictEqual(r.status, 200, how);
        assert.match(await r.text(), /id="key"[^>]*>[0-9a-f]{64}</, how);
    }
});

test('a post that loses the race for the link creates nothing and says it was used', async () => {
    const { nonce } = await openLink();
    lostRace = true;
    const r = await confirm({ token: TOKEN, confirm: nonce }, `__Host-sbomix_verify=${nonce}`);
    assert.strictEqual(r.status, 410);
    assert.deepStrictEqual(calls, ['consume']);
    assert.doesNotMatch(r.headers.get('set-cookie') || '', /sbomix_session/);
});

test('a link for an email that already has an account creates nothing', async () => {
    registered = true;
    const { r, html } = await openLink();
    assert.strictEqual(r.status, 200);
    assert.match(html, /Already verified/);
    assert.deepStrictEqual(calls, []);
});

test('an expired link is a 410 and a malformed one a 400', async () => {
    pending = false;
    assert.strictEqual((await openLink()).r.status, 410);
    assert.strictEqual((await fetch(`${base}/verify?token=nope`)).status, 400);
});

// Last: it uses up this address's hourly allowance.
test('/verify is rate limited', async () => {
    let r;
    for (let i = 0; i < 31; i++) r = await fetch(`${base}/verify?token=nope`);
    assert.strictEqual(r.status, 429);
    assert.strictEqual((await fetch(`${base}/verify`, { method: 'POST' })).status, 429);
});
