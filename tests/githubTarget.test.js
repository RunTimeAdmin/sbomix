'use strict';

// parseGitHubTarget: the URL and owner/repo forms check names the same way, and a
// branch URL keeps a branch name with slashes. scanTarget: a scan job's separate
// ref, with a repo given as a URL.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseGitHubTarget, scanTarget, resolveRef } = require('../src/github');

test('a branch URL keeps the whole branch name, slashes included', () => {
    assert.deepEqual(parseGitHubTarget('https://github.com/o/r/tree/feature/login'), { owner: 'o', repo: 'r', ref: 'feature/login', refOrFolder: true });
    assert.deepEqual(parseGitHubTarget('https://github.com/o/r/tree/v1.2.0'), { owner: 'o', repo: 'r', ref: 'v1.2.0' });
});

test('a folder URL is split into branch and folder by the branches the repo has', () => {
    const refs = ['main', 'feature/login', 'v1.2.0'].map((r) => `${'0'.repeat(40)}\trefs/${r[0] === 'v' ? 'tags' : 'heads'}/${r}\n`).join('');
    for (const [ref, want] of [
        ['main/src/parsers', 'main'],
        ['feature/login', 'feature/login'],
        ['feature/login/src', 'feature/login'],
        ['v1.2.0/src', 'v1.2.0'],
        ['mainly/src', 'mainly/src'],       // no such branch: git says so, by its full name
    ]) assert.equal(resolveRef(refs, ref), want);
    assert.equal(resolveRef('', 'main/src'), 'main/src');
});

test('a ref given on its own is never taken for a folder URL', () => {
    assert.equal(parseGitHubTarget('o/r@main/src').refOrFolder, undefined);
    assert.equal(scanTarget('https://github.com/o/r/tree/main/src', 'dev/x').refOrFolder, undefined);
});

test('a file URL takes only the ref, not the file path', () => {
    assert.deepEqual(parseGitHubTarget('https://github.com/o/r/blob/main/src/index.js'), { owner: 'o', repo: 'r', ref: 'main' });
});

test('the plain forms still parse', () => {
    assert.deepEqual(parseGitHubTarget('https://github.com/o/r'), { owner: 'o', repo: 'r', ref: undefined });
    assert.deepEqual(parseGitHubTarget('https://github.com/o/r.git/'), { owner: 'o', repo: 'r', ref: undefined });
    assert.deepEqual(parseGitHubTarget('o/r'), { owner: 'o', repo: 'r', ref: undefined });
    assert.deepEqual(parseGitHubTarget('o/r@feature/x'), { owner: 'o', repo: 'r', ref: 'feature/x' });
});

test('names GitHub would refuse are refused in both forms', () => {
    for (const bad of ['-o/r', '../r', 'o/..', './r', 'o/.', 'o', 'o/r/x',
        'https://github.com/-o/r', 'https://github.com/../r', 'https://github.com/o/..', 'https://github.com/o',
        'https://github.com/o%2F/r']) {
        assert.equal(parseGitHubTarget(bad), null, bad);
    }
});

test('a scan job with a URL and a separate ref clones that repo at that ref', () => {
    assert.deepEqual(scanTarget('https://github.com/o/r', 'main'), { owner: 'o', repo: 'r', ref: 'main' });
    assert.deepEqual(scanTarget('o/r', 'feature/x'), { owner: 'o', repo: 'r', ref: 'feature/x' });
    assert.deepEqual(scanTarget('https://github.com/o/r/tree/dev', null), { owner: 'o', repo: 'r', ref: 'dev' });
    assert.deepEqual(scanTarget('o/r@dev', 'main'), { owner: 'o', repo: 'r', ref: 'main' }, 'the separate ref wins');
    assert.equal(scanTarget('-o/r', 'main'), null);
});
