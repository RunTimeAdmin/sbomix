'use strict';

// Routes that take an ID check it is a UUID before Postgres sees it (Postgres
// would throw and the route would answer 500), and AI explain has a per-org
// hourly limit. db.query is stubbed: like Postgres, it throws on a non-UUID id.

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');

process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';
delete process.env.EXPLAIN_API_KEY;     // explain answers 501, which still counts against the limit
delete process.env.EXPLAIN_BASE_URL;

const db = require('../src/api/db');
const express = require('../src/api/node_modules/express');

const UUID = '6f1c2b8e-3d4a-4b5c-9e7f-0a1b2c3d4e5f';
let server, base, org = 'org_1';

before(async () => {
    db.query = async (sql, params = []) => {
        if (/FROM api_keys k/.test(sql)) return { rows: [{ org_id: org, scopes: ['org:admin', 'sbom:read'], org_name: 'o' }] };
        for (const p of params) {
            if (typeof p === 'string' && p !== org && !/^[0-9a-f-]{36}$/i.test(p) && !/^[a-z0-9-]+$/.test(p)) {
                throw Object.assign(new Error(`invalid input syntax for type uuid: "${p}"`), { code: '22P02' });
            }
        }
        if (/FROM applications/.test(sql)) return { rows: [{ id: UUID, name: 'app' }], rowCount: 1 };
        return { rows: [], rowCount: 0 };
    };
    const app = express();
    app.use(express.json());
    for (const r of ['keys', 'vex', 'scans', 'apps']) app.use(require(`../src/api/routes/${r}`));
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

const call = (method, path) => fetch(base + path, { method, headers: { authorization: 'Bearer test-key' } });

test('a malformed ID is a 404 or 400, not a 500', async () => {
    for (const [method, path, want] of [
        ['DELETE', '/api/v1/keys/not-a-uuid',     404],
        ['DELETE', '/api/v1/vex/1%27%20OR%201',   404],
        ['GET',    '/api/v1/scan/12345',          404],
        ['GET',    '/api/v1/apps/app/diff?from=x&to=' + UUID, 400],
        ['GET',    '/api/v1/apps/app/diff?from=' + UUID + '&to=x', 400],
        ['GET',    `/api/v1/apps/app/diff?from=${UUID}&from=${UUID}&to=${UUID}`, 400],
    ]) {
        assert.equal((await call(method, path)).status, want, `${method} ${path}`);
    }
});

test('a well-formed ID that matches nothing is still a 404', async () => {
    assert.equal((await call('DELETE', `/api/v1/keys/${UUID}`)).status, 404);
    assert.equal((await call('DELETE', `/api/v1/vex/${UUID}`)).status, 404);
    assert.equal((await call('GET', `/api/v1/scan/${UUID}`)).status, 404);
});

test('AI explain allows 10 calls an hour per org, and each org has its own count', async () => {
    org = 'org_explain_a';
    for (let i = 0; i < 10; i++) assert.equal((await call('POST', '/api/v1/apps/app/explain')).status, 501, `call ${i + 1}`);
    const limited = await call('POST', '/api/v1/apps/app/explain');
    assert.equal(limited.status, 429);
    assert.match((await limited.json()).error, /10 an hour/);

    org = 'org_explain_b';
    assert.equal((await call('POST', '/api/v1/apps/app/explain')).status, 501);
    org = 'org_1';
});
