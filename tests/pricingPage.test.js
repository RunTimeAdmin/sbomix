'use strict';

// The CSP the API sends (script-src-attr 'none') blocks onclick="" and friends,
// so the pricing page has to wire its buttons from the script block.

const { test, before, after } = require('node:test');
const assert = require('node:assert');

process.env.HMAC_SECRET       = process.env.HMAC_SECRET || 'test-secret';
process.env.STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder';

const app = require('../src/api/app');
const db  = require('../src/api/db');

let server, page, csp;

before(async () => {
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    const r = await fetch(`http://127.0.0.1:${server.address().port}/pricing`);
    csp  = r.headers.get('content-security-policy');
    page = await r.text();
});

after(async () => {
    server.close();
    await db.pool.end().catch(() => {});
});

test('the pricing page has no inline handlers, which the CSP blocks', () => {
    assert.match(csp, /script-src-attr 'none'/);
    assert.deepStrictEqual(page.match(/<[^>]*\son[a-z]+\s*=[^>]*>/gi) || [], []);
});

for (const mode of ['monthly', 'annual']) {
    test(`the ${mode} button is wired to setBilling`, () => {
        assert.match(page, new RegExp(`id="btn-${mode}"`));
        assert.match(page, new RegExp(`getElementById\\('btn-${mode}'\\)\\.addEventListener\\('click', *\\(\\) => setBilling\\('${mode}'\\)\\)`));
    });
}
