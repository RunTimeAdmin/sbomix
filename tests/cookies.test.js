'use strict';

// The names and attributes of the API's cookies, and which name counts as ours.

const { test, afterEach } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';

const { setCookie, readCookie } = require('../src/api/services/cookies');
const { validateSession, validateSessionWithOrg, deleteSession } = require('../src/api/services/sessionService');
const db = require('../src/api/db');

const nodeEnv = process.env.NODE_ENV;
afterEach(() => { if (nodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = nodeEnv; });

test('a cookie has everything a browser asks of a __Host- name: Secure, Path=/ and no Domain', () => {
    for (const env of [undefined, 'production', 'test']) {
        if (env) process.env.NODE_ENV = env; else delete process.env.NODE_ENV;
        assert.strictEqual(setCookie('a', 'v', 60), '__Host-a=v; HttpOnly; Secure; SameSite=Strict; Max-Age=60; Path=/');
        assert.strictEqual(setCookie('a', '', 0, 'Lax'), '__Host-a=; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Path=/');
    }
});

test('development runs over http: no Secure, so no prefix', () => {
    process.env.NODE_ENV = 'development';
    assert.strictEqual(setCookie('a', 'v', 60), 'a=v; HttpOnly; SameSite=Strict; Max-Age=60; Path=/');
    assert.strictEqual(readCookie('a=v', 'a'), 'v');
    assert.strictEqual(readCookie('__Host-a=v', 'a'), null);
});

test('only the exact name counts', () => {
    for (const header of ['__Host-a=v', 'x=1; __Host-a=v', 'x=1;__Host-a=v; y=2', 'a=planted; __Host-a=v', 'x; __Host-a=v', '\t __Host-a=v']) {
        assert.strictEqual(readCookie(header, 'a'), 'v', JSON.stringify(header));
    }
    for (const header of [undefined, '', 'a=v', '__host-a=v', '__HOST-a=v', '__Secure-a=v', '__Host-ab=v', 'x__Host-a=v', '__Host-a', '__Host-a=', 'x=__Host-a=v']) {
        assert.strictEqual(readCookie(header, 'a'), null, JSON.stringify(header));
    }
});

test('a name with any other character in front is another name, also after a round trip through HTTP', async () => {
    const seen = [];
    const server = http.createServer((req, res) => { seen.push(req.headers.cookie); res.end(); });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        for (let code = 0x80; code <= 0xff; code++) {
            await new Promise((resolve, reject) => http.get({
                host: '127.0.0.1', port: server.address().port,
                headers: { cookie: `x=1; ${String.fromCharCode(code)}__Host-a=planted; __Host-a=v` },
            }, (res) => { res.resume(); res.on('end', resolve); }).on('error', reject));
        }
    } finally {
        server.close();
    }
    assert.strictEqual(seen.length, 128);
    assert.ok(seen.some((c) => c.includes('\u00a0__Host-a')), 'the byte arrives');
    for (const header of seen) assert.strictEqual(readCookie(header, 'a'), 'v', JSON.stringify(header));
    for (const c of ['\v', '\f', '\u2003', '\ufeff', '\u0085']) assert.strictEqual(readCookie(`${c}__Host-a=v`, 'a'), null);
});

test('a long header takes no time', () => {
    const start = process.hrtime.bigint();
    readCookie(`${' '.repeat(500_000)}x`, 'a');
    readCookie(`x=${'\t '.repeat(250_000)};`.repeat(2), 'a');
    assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 500);
});

test('a session is only looked up for the prefixed cookie', async (t) => {
    let queries = 0;
    t.mock.method(db, 'query', async () => { queries++; return { rows: [{ org_id: 'org_1', id: 'org_1', name: 'Acme' }] }; });
    const token = 'a'.repeat(64);
    for (const header of [`sbomix_session=${token}`, `\u00a0__Host-sbomix_session=${token}`]) {
        assert.strictEqual(await validateSession(header), null);
        assert.strictEqual(await validateSessionWithOrg(header), null);
        await deleteSession(header);
    }
    assert.strictEqual(queries, 0);
    assert.strictEqual(await validateSession(`__Host-sbomix_session=${token}`), 'org_1');
    assert.strictEqual((await validateSessionWithOrg(`__Host-sbomix_session=${token}`)).id, 'org_1');
    await deleteSession(`__Host-sbomix_session=${token}`);
    assert.strictEqual(queries, 3);
});
