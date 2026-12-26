'use strict';

// Login, sign-up and key recovery answer without waiting for the mail provider.
// Only one kind of address gets a mail, so waiting would show which kind it is.
// Mail and the database are stubbed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const db           = require('../src/api/db');
const emailService = require('../src/api/services/emailService');
const { sendEmail: realSendEmail } = emailService;

let server, base, mails, mail;
emailService.sendEmail = (msg) => { mails.push(msg.to); return mail(); };   // before the routes copy it
const app = require('../src/api/app');

before(async () => {
    db.query = async (sql, params) =>
        ({ rows: /FROM organizations/.test(sql) && params[0] === 'known@example.com' ? [{ id: 'org_1', name: 'Acme' }] : [] });
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.closeAllConnections();
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { mails = []; });

async function post(pathname, email) {
    const r = await fetch(base + pathname, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email, orgName: 'Acme' }),
        signal: AbortSignal.timeout(5000),
    });
    return { status: r.status, body: await r.json() };
}

for (const [pathname, mailed, other] of [
    ['/api/v1/login',      'known@example.com', 'new@example.com'],
    ['/api/v1/register',   'new@example.com',   'known@example.com'],
    ['/api/v1/resend-key', 'known@example.com', 'new@example.com'],
]) {
    test(`${pathname}: same answer with a mail provider that hangs or fails as with no mail at all`, async () => {
        const expected = await post(pathname, other);
        assert.strictEqual(expected.status, 200);
        assert.deepStrictEqual(mails, []);

        // One stub, both faults: resend-key allows three requests an hour.
        mail = () => new Promise(() => {});
        assert.deepStrictEqual(await post(pathname, mailed), expected);
        mail = async () => { throw new Error('connect ETIMEDOUT'); };
        assert.deepStrictEqual(await post(pathname, mailed), expected);
        assert.deepStrictEqual(mails, [mailed, mailed]);
    });
}

test('a request to the mail provider has a deadline', async () => {
    const realFetch = global.fetch;
    const key = process.env.RESEND_API_KEY;
    let signal;
    process.env.RESEND_API_KEY = 'test';
    global.fetch = async (_url, init) => { signal = init.signal; return new Response('{}'); };
    try {
        await realSendEmail({ to: 'a@example.com', subject: 's', html: 'h' });
    } finally {
        global.fetch = realFetch;
        if (key === undefined) delete process.env.RESEND_API_KEY; else process.env.RESEND_API_KEY = key;
    }
    assert.ok(signal instanceof AbortSignal);
});
