'use strict';

// Login, sign-up and key recovery answer before they store a link and mail it.
// Only one kind of address gets that far, so waiting would show which kind it is.
// Mail and the database are stubbed.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const db           = require('../src/api/db');
const emailService = require('../src/api/services/emailService');
const { sendEmail: realSendEmail } = emailService;

let server, base, mails, mail, write, writes;
emailService.sendEmail = (msg) => { mails.push(msg.to); return mail(); };   // before the routes copy it
const app = require('../src/api/app');

before(async () => {
    db.query = async (sql, params) => {
        if (/^\s*(INSERT|DELETE)/.test(sql)) { writes++; await write(); return { rows: [] }; }
        return { rows: params[0] === 'known@example.com' ? [{ id: 'org_1', name: 'Acme' }] : [] };
    };
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.closeAllConnections();
    server.close();
    await db.pool.end().catch(() => {});
});

beforeEach(() => { mails = []; writes = 0; mail = write = async () => {}; });

let visitor = 0;
async function post(pathname, email) {
    const r = await fetch(base + pathname, {
        method: 'POST',
        // Another address each time, or the hourly limits answer instead.
        headers: { 'content-type': 'application/json', 'x-forwarded-for': `192.0.2.${++visitor}` },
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
    test(`${pathname}: same answer whether or not the address gets a mail`, async () => {
        const hangs = () => new Promise(() => {});
        const fails = async () => { throw new Error('connect ETIMEDOUT'); };

        const expected = await post(pathname, other);
        assert.strictEqual(expected.status, 200);
        assert.deepStrictEqual([writes, mails], [0, []]);

        assert.deepStrictEqual(await post(pathname, mailed), expected);
        assert.deepStrictEqual(mails, [mailed]);

        for (const fault of [hangs, fails]) {
            mail = fault;
            assert.deepStrictEqual(await post(pathname, mailed), expected);
        }
        assert.deepStrictEqual(mails, [mailed, mailed, mailed]);

        const before = writes;
        for (const fault of [hangs, fails]) {
            write = fault;
            assert.deepStrictEqual(await post(pathname, mailed), expected);
        }
        assert.strictEqual(writes, before + 2);
        assert.strictEqual(mails.length, 3, 'no link is mailed that was not stored');
    });
}

test('a request to the mail provider has a deadline', async (t) => {
    const timeout = t.mock.method(AbortSignal, 'timeout');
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
    assert.strictEqual(timeout.mock.callCount(), 1);
    assert.strictEqual(signal, timeout.mock.calls[0].result);
    assert.ok(timeout.mock.calls[0].arguments[0] <= 15_000);
});
