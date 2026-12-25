'use strict';

// Clones of repositories we do not control: hardened git arguments, refs that
// cannot pass as options, and symlinks checked out as plain files.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('child_process');
const fs   = require('fs');
const os   = require('os');
const path = require('path');

const { buildCloneArgs, assertSafeRef, cloneRepo, cloneRepoAsync } = require('../src/github');

describe('buildCloneArgs', () => {
    test('hardening comes before clone and -- comes before the URL', () => {
        const args = buildCloneArgs('https://github.com/o/r.git', 'v1.2.0', '/tmp/d', { noTags: true });
        assert.deepEqual(args, [
            '-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never',
            'clone', '--depth=1', '--single-branch', '--no-tags',
            '--branch', 'v1.2.0', '--', 'https://github.com/o/r.git', '/tmp/d',
        ]);
    });

    test('no ref means no --branch, and --no-tags only on request', () => {
        for (const ref of [undefined, null, '']) {
            const args = buildCloneArgs('u', ref, 'd');
            assert.ok(!args.includes('--branch'), `ref ${JSON.stringify(ref)}`);
            assert.ok(!args.includes('--no-tags'));
        }
    });

    test('refs that look like options or are not branch names are rejected', () => {
        for (const ref of ['-u', '--upload-pack=touch /tmp/x', 'a..b', 'a b', 'a\nb', '~1', 'a:b',
                           'a^', 'a?', 'a*', 'a[b', 'a\\b', '@{-1}', 'x'.repeat(251), 42]) {
            assert.throws(() => buildCloneArgs('u', ref, 'd'), /Invalid git ref/, `ref ${JSON.stringify(ref)}`);
        }
    });

    test('ordinary branch and tag names pass', () => {
        for (const ref of ['main', 'v1.2.0', 'feature/x', 'release-1.0', 'a_b.c', 'x'.repeat(250)]) {
            assert.doesNotThrow(() => assertSafeRef(ref), ref);
        }
    });
});

// Proves the flag does what the comment claims: git writes the symlink as a
// plain file holding the link text. Needs a POSIX checkout that supports symlinks.
describe('git honors core.symlinks=false on clone', {
    skip: (process.platform === 'win32' && 'Windows checkouts do not create symlinks by default')
        || (spawnSync('git', ['--version']).status !== 0 && 'git is not installed'),
}, () => {
    test('a symlink in the source repo arrives as a regular file', () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-symlink-'));
        try {
            const src = path.join(tmp, 'src');
            fs.mkdirSync(src);
            const git = (args, cwd) => {
                const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
                assert.equal(r.status, 0, r.stderr);
            };
            git(['init', '-q'], src);
            fs.symlinkSync('/etc/hostname', path.join(src, 'package-lock.json'));
            git(['add', '.'], src);
            git(['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'link'], src);

            const dst = path.join(tmp, 'dst');
            // Only core.symlinks here: protocol.file.allow=never would (correctly) refuse a local clone.
            git(['-c', 'core.symlinks=false', 'clone', '-q', src, dst], tmp);

            const st = fs.lstatSync(path.join(dst, 'package-lock.json'));
            assert.equal(st.isSymbolicLink(), false);
            assert.equal(fs.readFileSync(path.join(dst, 'package-lock.json'), 'utf8'), '/etc/hostname');
        } finally {
            fs.rmSync(tmp, { recursive: true, force: true });
        }
    });
});

// The two real call sites, not just the builder: a stand-in git on PATH records
// the arguments it was given. Reverting either call site to a bare 'clone' fails this.
describe('cloneRepo and cloneRepoAsync hand git the hardened arguments', {
    skip: process.platform === 'win32' && 'needs a POSIX shell to stand in for git',
}, () => {
    let tmp, log, oldPath;
    before(() => {
        tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-fakegit-'));
        const bin = path.join(tmp, 'bin');
        fs.mkdirSync(bin);
        log = path.join(tmp, 'git-args');
        fs.writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nprintf '%s\\n' "$@" >> "${log}"\nprintf '%s\\n' "$FAKE_GIT_STDERR" >&2\nexit 1\n`, { mode: 0o755 });
        oldPath = process.env.PATH;
        process.env.PATH = `${bin}${path.delimiter}${oldPath}`;
    });
    after(() => {
        process.env.PATH = oldPath;
        delete process.env.FAKE_GIT_STDERR;
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const recorded = () => fs.readFileSync(log, 'utf8').trim().split('\n');
    const checkArgs = (args) => {
        assert.deepEqual(args.slice(0, 5), ['-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never', 'clone']);
        assert.equal(args[args.indexOf('--branch') + 1], 'v1.0.0');
        assert.equal(args[args.indexOf('--') + 1], 'https://github.com/o/r.git');
    };

    test('cloneRepo (CLI)', () => {
        fs.rmSync(log, { force: true });
        assert.throws(() => cloneRepo({ owner: 'o', repo: 'r', ref: 'v1.0.0' }, { quiet: true }));
        checkArgs(recorded());
    });

    test('cloneRepoAsync (hosted scanner)', async () => {
        fs.rmSync(log, { force: true });
        await assert.rejects(cloneRepoAsync({ owner: 'o', repo: 'r', ref: 'v1.0.0' }));
        checkArgs(recorded());
    });

    // The stand-in fails every command, so the clone still gets the full name.
    test('a folder URL looks up the refs first, with the same hardening', async () => {
        const target = { owner: 'o', repo: 'r', ref: 'main/src', refOrFolder: true };
        for (const clone of [async () => cloneRepo(target, { quiet: true }), () => cloneRepoAsync(target)]) {
            fs.rmSync(log, { force: true });
            await assert.rejects(clone);
            const args = recorded();
            assert.deepEqual(args.slice(0, 9), ['-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never',
                'ls-remote', '--heads', '--tags', '--', 'https://github.com/o/r.git']);
            assert.equal(args[args.indexOf('--branch') + 1], 'main/src');
        }
    });

    test('a hostile ref never reaches git', () => {
        fs.rmSync(log, { force: true });
        assert.throws(() => cloneRepo({ owner: 'o', repo: 'r', ref: '--upload-pack=touch /tmp/x' }, { quiet: true }), /Invalid git ref/);
        assert.equal(fs.existsSync(log), false, 'git was spawned');
    });

    test('a missing branch and a missing repo get different errors', async () => {
        const target = { owner: 'o', repo: 'r', ref: 'nope' };
        for (const [stderr, message] of [
            ['fatal: Remote branch nope not found in upstream origin', "Ref 'nope' not found in o/r"],
            ["remote: Repository not found.\nfatal: repository 'https://github.com/o/r.git/' not found", 'Repository not found: o/r'],
        ]) {
            process.env.FAKE_GIT_STDERR = stderr;
            assert.throws(() => cloneRepo(target, { quiet: true }), { message });
            await assert.rejects(cloneRepoAsync(target), { message });
        }
    });
});
