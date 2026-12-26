'use strict';

// Sign-up links and GitHub sign-in against a real Postgres, because the rules
// tested here live in the SQL. GitHub is stubbed. Skipped without a database.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');

process.env.GITHUB_CLIENT_ID     = 'test-client';
process.env.GITHUB_CLIENT_SECRET = 'test-secret';
process.env.HMAC_SECRET          = process.env.HMAC_SECRET || 'test-secret';

const db = require('../src/api/db');
const orgsRepo = require('../src/api/repositories/orgsRepo');
const emailService = require('../src/api/services/emailService');
const mails = [];
emailService.sendEmail = async (msg) => { mails.push(msg); };   // before the route copies it
const express = require('../src/api/node_modules/express');
const githubAuth = require('../src/api/routes/githubAuth');

const run = crypto.randomBytes(6).toString('hex');
const address = (name) => `signupdb-${name}-${run}@sbomix.test`;
const newGithubId = () => crypto.randomInt(1e12, 9e12);
let available = false, server, base, ghUser, ghEmail;
const realFetch = global.fetch;

before(async () => {
    try { await db.query('SELECT 1'); available = true; } catch { return; }
    const app = express();
    app.use(githubAuth);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
    global.fetch = async (url, init) => {
        const u = String(url);
        if (u.startsWith(base)) return realFetch(url, init);
        if (u.endsWith('/access_token')) return Response.json({ access_token: 'gho_test' });
        if (u.endsWith('/user'))         return Response.json(ghUser);
        if (u.endsWith('/user/emails'))  return Response.json([{ email: ghEmail, primary: true, verified: true }]);
        throw new Error(`unexpected fetch ${u}`);
    };
});

after(async () => {
    global.fetch = realFetch;
    if (server) server.close();
    if (available) {
        await db.query('DELETE FROM organizations WHERE email LIKE $1', [`signupdb-%-${run}@sbomix.test`]);
        await db.query('DELETE FROM email_verifications WHERE email LIKE $1', [`signupdb-%-${run}@sbomix.test`]);
    }
    await db.pool.end().catch(() => {});
});

async function githubSignIn(id, email) {
    ghUser = { id, login: 'octo' };
    ghEmail = email;
    const start  = await fetch(`${base}/auth/github`, { redirect: 'manual' });
    const state  = new URL(start.headers.get('location')).searchParams.get('state');
    const cookie = start.headers.get('set-cookie').split(';')[0];
    const res = await fetch(`${base}/auth/github/callback?code=c&state=${state}`, { redirect: 'manual', headers: { cookie } });
    const signedIn = /__Host-sbomix_session=[0-9a-f]{64}/.test(res.headers.get('set-cookie') || '');
    assert.ok(res.headers.getSetCookie().some((c) => /^__Host-sbomix_gh_state=; .*Max-Age=0/.test(c)), 'the state works once');
    return { location: res.headers.get('location'), signedIn };
}

async function insertOrg(email, githubId = null) {
    const { rows } = await db.query(
        'INSERT INTO organizations (name, email, api_key, github_id) VALUES ($1, $2, $3, $4) RETURNING id',
        ['Signup DB', email, crypto.randomBytes(32).toString('hex'), githubId]);
    return rows[0].id;
}
const orgsFor = async (email) => (await db.query('SELECT id, github_id FROM organizations WHERE lower(email) = $1', [email])).rows;

test('two requests with one sign-up link: only one gets it', async (t) => {
    if (!available) return t.skip('Postgres unavailable');
    const hash = crypto.randomBytes(32).toString('hex');
    await orgsRepo.upsertEmailVerification(db, address('race'), 'Race', hash, new Date(Date.now() + 60_000));
    const use = () => db.tx(async (client) => {
        const link = await orgsRepo.consumeEmailVerification(client, hash);
        await client.query('SELECT pg_sleep(0.1)');   // hold the row so the two overlap
        return link;
    });
    const won = (await Promise.all([use(), use()])).filter(Boolean);
    assert.deepStrictEqual(won, [{ email: address('race'), org_name: 'Race' }]);
});

test('an expired sign-up link cannot be used', async (t) => {
    if (!available) return t.skip('Postgres unavailable');
    const hash = crypto.randomBytes(32).toString('hex');
    await orgsRepo.upsertEmailVerification(db, address('old'), 'Old', hash, new Date(Date.now() - 1000));
    assert.strictEqual(await orgsRepo.consumeEmailVerification(db, hash), null);
});

test('a GitHub email in mixed case links to the existing org', async (t) => {
    if (!available) return t.skip('Postgres unavailable');
    const id = await insertOrg(address('case'));
    const github = newGithubId();
    const res = await githubSignIn(github, address('case').replace('signupdb', 'SignupDB'));
    assert.ok(res.signedIn);
    assert.deepStrictEqual(await orgsFor(address('case')), [{ id, github_id: String(github) }]);
});

test('an org linked to one GitHub account refuses another with the same email', async (t) => {
    if (!available) return t.skip('Postgres unavailable');
    const first = newGithubId();
    const id = await insertOrg(address('bound'), String(first));
    const other = await githubSignIn(newGithubId(), address('bound'));
    assert.deepStrictEqual(other, { location: '/login?error=account_conflict', signedIn: false });
    assert.deepStrictEqual(await orgsFor(address('bound')), [{ id, github_id: String(first) }]);
    assert.ok((await githubSignIn(first, address('bound'))).signedIn, 'the linked account still signs in');
});

test('a new GitHub org gets no key by email and none it cannot see', async (t) => {
    if (!available) return t.skip('Postgres unavailable');
    mails.length = 0;
    assert.ok((await githubSignIn(newGithubId(), address('new'))).signedIn);
    const [org] = await orgsFor(address('new'));
    const { rows } = await db.query('SELECT 1 FROM api_keys WHERE org_id = $1', [org.id]);
    assert.strictEqual(rows.length, 0);
    assert.strictEqual(mails.length, 1);
    assert.doesNotMatch(mails[0].html, /[0-9a-f]{64}/);
});
