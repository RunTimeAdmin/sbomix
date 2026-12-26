'use strict';

// GitHub sign-in callback: a failed profile fetch and a callback from another
// browser must never reach the org lookup. GitHub and the database are stubbed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.GITHUB_CLIENT_ID     = 'test-client';
process.env.GITHUB_CLIENT_SECRET = 'test-secret';
process.env.APP_URL              = 'https://sbom.selfhost.test';

const db = require('../src/api/db');
const express = require('../src/api/node_modules/express');
const githubAuth = require('../src/api/routes/githubAuth');

let server, base, txCalls, userStatus;
const realFetch = global.fetch;

before(async () => {
    db.tx = async () => { txCalls++; throw new Error('org lookup must not run'); };
    const app = express();
    app.use(githubAuth);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;

    global.fetch = async (url, init) => {
        const u = String(url);
        if (u.startsWith(base)) return realFetch(url, init);
        if (!(init.signal instanceof AbortSignal)) throw new Error(`no deadline on ${u}`);
        if (u === 'https://github.com/login/oauth/access_token') {
            return Response.json({ access_token: 'gho_test' });
        }
        if (u === 'https://api.github.com/user') {
            return Response.json({ message: 'API rate limit exceeded' }, { status: userStatus });
        }
        if (u === 'https://api.github.com/user/emails') {
            return Response.json([{ email: 'victim@example.com', primary: true, verified: true }]);
        }
        throw new Error(`unexpected fetch ${u}`);
    };
});

after(async () => {
    global.fetch = realFetch;
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { txCalls = 0; userStatus = 403; });

async function startFlow() {
    const res = await fetch(`${base}/auth/github`, { redirect: 'manual' });
    const state = new URL(res.headers.get('location')).searchParams.get('state');
    // Lax, not Strict: the browser comes back from github.com.
    assert.match(res.headers.get('set-cookie'),
        /^__Host-sbomix_gh_state=[0-9a-f]{32}; HttpOnly; Secure; SameSite=Lax; Max-Age=600; Path=\/$/);
    const cookie = res.headers.get('set-cookie').split(';')[0];
    return { state, cookie };
}

test('failed /user call is refused before any org lookup', async () => {
    const { state, cookie } = await startFlow();
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${state}`,
        { redirect: 'manual', headers: { cookie } });
    assert.strictEqual(res.headers.get('location'), '/login?error=github_user');
    assert.strictEqual(txCalls, 0);
});

test('callback without the state cookie is refused (login CSRF)', async () => {
    const { state } = await startFlow();
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${state}`,
        { redirect: 'manual' });
    assert.strictEqual(res.headers.get('location'), '/login?error=invalid');
    assert.strictEqual(txCalls, 0);
});

test('callback with a different browser\'s state cookie is refused', async () => {
    const attacker = await startFlow();
    const victim = await startFlow();
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${attacker.state}`,
        { redirect: 'manual', headers: { cookie: victim.cookie } });
    assert.strictEqual(res.headers.get('location'), '/login?error=invalid');
    assert.strictEqual(txCalls, 0);
});

test('a state cookie without the prefix is refused', async () => {
    const { state } = await startFlow();
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${state}`,
        { redirect: 'manual', headers: { cookie: `sbomix_gh_state=${state}` } });
    assert.strictEqual(res.headers.get('location'), '/login?error=invalid');
    assert.strictEqual(txCalls, 0);
});

test('the callback works once per browser: it clears the state cookie', async () => {
    const { state, cookie } = await startFlow();
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${state}`,
        { redirect: 'manual', headers: { cookie } });
    assert.match(res.headers.get('set-cookie'), /^__Host-sbomix_gh_state=; .*Max-Age=0/);
});

test('an empty state never matches an empty or missing cookie', async () => {
    for (const cookie of ['', '__Host-sbomix_gh_state=']) {
        const res = await fetch(`${base}/auth/github/callback?code=c&state=`,
            { redirect: 'manual', headers: { cookie } });
        assert.strictEqual(res.headers.get('location'), '/login?error=invalid');
    }
});

// Last: it uses up this address's hourly allowance.
test('the callback is rate limited', async () => {
    let res;
    for (let i = 0; i < 31; i++) res = await fetch(`${base}/auth/github/callback`, { redirect: 'manual' });
    assert.strictEqual(res.status, 429);
});
