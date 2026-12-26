'use strict';

// Pages the API serves run on the same origin as the dashboard and its session
// cookie, so a third-party script or stylesheet must be pinned to one exact
// version and carry a Subresource Integrity hash: a changed file then fails to
// load instead of running.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('fs');
const path = require('path');

const PAGES = path.join(__dirname, '..', 'src', 'api');
const pages = fs.readdirSync(PAGES).filter((f) => f.endsWith('.html'));

function externalAssets(html) {
    const tags = html.match(/<(script|link)\b[^>]*>/gi) || [];
    return tags
        .map((tag) => ({ tag, url: (/\b(?:src|href)="(https?:\/\/[^"]+)"/i.exec(tag) || [])[1] }))
        .filter(({ tag, url }) => url && (/^<script/i.test(tag) || /rel="stylesheet"/i.test(tag)));
}

test('the API serves HTML pages to check', () => {
    assert.ok(pages.includes('docs.html') && pages.includes('pricing.html'), pages.join(', '));
});

for (const page of pages) {
    test(`${page}: third-party scripts and stylesheets are pinned and hashed`, () => {
        const html = fs.readFileSync(path.join(PAGES, page), 'utf8');
        for (const { tag, url } of externalAssets(html)) {
            assert.match(tag, /\bintegrity="sha(256|384|512)-[A-Za-z0-9+/=]+"/, `no integrity hash: ${url}`);
            assert.match(tag, /\bcrossorigin="anonymous"/, `integrity needs crossorigin: ${url}`);
            assert.match(url, /@\d+\.\d+\.\d+\//, `not pinned to an exact version: ${url}`);
        }
    });
}

test('docs.html: the CSP allows exactly the pinned files, not the whole CDN', () => {
    const urls   = externalAssets(fs.readFileSync(path.join(PAGES, 'docs.html'), 'utf8')).map(({ url }) => url);
    const [js, css] = ['.js', '.css'].map((ext) => urls.filter((u) => u.endsWith(ext)));
    assert.deepStrictEqual([js.length, css.length, urls.length], [1, 1, 2]);
    const router = require('../src/api/routes/staticPages');
    const layer  = router.stack.find((l) => l.route?.path === '/docs');
    let csp;
    layer.route.stack[0].handle({}, { setHeader: (_name, value) => { csp = value; }, sendFile() {} });
    assert.deepStrictEqual(Object.fromEntries(csp.split(';').map((d) => d.trim().split(/\s+/)).map(([name, ...v]) => [name, v.join(' ')])), {
        'default-src': "'self'", 'script-src': `'self' ${js[0]}`, 'style-src': `'self' 'unsafe-inline' ${css[0]}`,
        'connect-src': "'self'", 'img-src': "'self' data:", 'font-src': "'self'", 'object-src': "'none'", 'frame-src': "'none'",
    });
});
