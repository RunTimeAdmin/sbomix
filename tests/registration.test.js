'use strict';

// Registration emails must link to the deployment's own APP_URL. The email
// sender and the org repository are stubbed: no database or mail provider needed.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http   = require('node:http');

process.env.APP_URL = 'https://sbom.selfhost.test';
process.env.HMAC_SECRET = process.env.HMAC_SECRET || 'test-secret';   // registration stores an HMAC of the token

const db = require('../src/api/db');
const emailService = require('../src/api/services/emailService');
const orgsRepo = require('../src/api/repositories/orgsRepo');

const sent = [];
emailService.sendEmail = async (msg) => { sent.push(msg); };   // set before the route destructures it
orgsRepo.findByEmail = async () => null;
orgsRepo.upsertEmailVerification = async () => {};

const express = require('../src/api/node_modules/express');
const registration = require('../src/api/routes/registration');

let server, base;

before(async () => {
    const app = express();
    app.use(express.json());
    app.use(registration);
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

function post(pathname, payload) {
    return new Promise((resolve, reject) => {
        const req = http.request(`${base}${pathname}`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
        }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
        req.on('error', reject);
        req.end(JSON.stringify(payload));
    });
}

test('verification email links to APP_URL, not the hosted domain', async () => {
    assert.strictEqual(await post('/api/v1/register', { email: 'a@example.com', orgName: 'Acme' }), 200);
    assert.strictEqual(sent.length, 1);
    assert.match(sent[0].html, /https:\/\/sbom\.selfhost\.test\/verify\?token=[0-9a-f]{64}/);
    assert.ok(!sent[0].html.includes('api.sbomix.com'));
});
