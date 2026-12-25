'use strict';

const { spawnSync, execFile } = require('child_process');
const { promisify } = require('util');
const fs = require('fs');
const path = require('path');
const os = require('os');

const execFileAsync = promisify(execFile);

// Shown when the `git` binary isn't on PATH. Remote-repo scanning shells out
// to `git clone`; without git, spawn fails with ENOENT and (previously) an
// empty "git clone failed:" message. Local-directory scans need no git.
const GIT_MISSING_MSG =
    'git is required to scan a remote GitHub repo, but it was not found on your PATH.\n' +
    '  → Install git (https://git-scm.com/downloads), or scan a local directory instead:  sbomix .';

// git streams progress ("Updating files: 42%") to stderr; on failure that
// buries the real cause. Keep only the lines that explain the failure, and add
// an actionable hint for the common Windows long-path checkout error.
function gitErrorDetail(stderr) {
    const lines = String(stderr).split(/\r?\n/).map((l) => l.trim());
    let meaningful = lines.filter((l) => /^(fatal|error|warning|remote):/i.test(l));
    if (meaningful.length === 0) meaningful = lines.filter(Boolean).slice(-3);
    let msg = meaningful.join('\n');
    if (/Filename too long|unable to checkout working tree/i.test(stderr)) {
        msg += '\n  hint: this repo has file paths longer than Windows allows. Enable long paths:'
            +  '\n        git config --global core.longpaths true';
    }
    return msg;
}

/**
 * Parse a GitHub target string into { owner, repo, ref }
 *
 * Accepts:
 *   owner/repo
 *   owner/repo@v1.2.0
 *   owner/repo@main
 *   https://github.com/owner/repo
 *   https://github.com/owner/repo/tree/v1.2.0
 *   https://github.com/owner/repo/tree/feature/login   (ref feature/login)
 */
function parseGitHubTarget(str) {
    const s = str.replace(/\/+$/, '');

    // Full HTTPS URL
    if (s.startsWith('https://github.com/') || s.startsWith('http://github.com/')) {
        const parts = new URL(s).pathname.replace(/^\//, '').split('/');
        const owner = parts[0];
        const repo  = parts[1]?.replace(/\.git$/, '');
        // A branch URL is tree/<branch>, and a branch name can hold slashes. A blob
        // URL is blob/<ref>/<file path>, so there only the first segment is the ref.
        const ref = parts[2] === 'tree' ? parts.slice(3).join('/')
                  : parts[2] === 'blob' ? parts[3] : undefined;
        if (!validNames(owner, repo)) return null;
        const target = { owner, repo, ref: ref || undefined };
        // tree/main/src is a folder on main, tree/feature/login is a branch. Only the
        // repo's own refs can tell, so the clone looks them up (resolveRef).
        if (parts[2] === 'tree' && ref.includes('/')) target.refOrFolder = true;
        return target;
    }

    // owner/repo[@ref] shorthand
    const m = s.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:@(.+))?$/);
    if (m && validNames(m[1], m[2])) return { owner: m[1], repo: m[2], ref: m[3] || undefined };

    return null;
}

// A scan job stores the ref apart from the repo, which may be a URL, so appending
// "@ref" would land in the repo name. A ref given on its own wins.
function scanTarget(repo, ref) {
    const target = parseGitHubTarget(repo);
    if (target && ref) {
        target.ref = ref;
        delete target.refOrFolder;
    }
    return target;
}

/**
 * The branch or tag in a "<ref>/<folder>" path: the longest leading part that the
 * repo has. The path itself when nothing matches, so git's error names all of it.
 *
 * @param {string} lsRemote  output of git ls-remote --heads --tags
 * @param {string} refPath
 */
function resolveRef(lsRemote, refPath) {
    const refs = new Set(String(lsRemote).split('\n').map((l) => l.split('\t')[1]?.replace(/^refs\/(heads|tags)\//, '')));
    for (let ref = refPath; ref; ref = ref.slice(0, Math.max(ref.lastIndexOf('/'), 0))) {
        if (refs.has(ref)) return ref;
    }
    return refPath;
}

const lsRemoteArgs = (remoteUrl) => [...CLONE_HARDENING, 'ls-remote', '--heads', '--tags', '--', remoteUrl];
const LS_REMOTE_BUFFER = 64 * 1024 * 1024;   // big repos have tens of thousands of refs

// Names GitHub allows: never '.' or '..', and an owner never starts with '-'.
const NAME_RE = /^[A-Za-z0-9_.-]+$/;
function validNames(owner, repo) {
    return NAME_RE.test(owner || '') && NAME_RE.test(repo || '')
        && owner !== '.' && owner !== '..' && repo !== '.' && repo !== '..'
        && !owner.startsWith('-');
}

function isGitHubTarget(str) {
    return parseGitHubTarget(str) !== null;
}

// We clone repositories we do not control. Check symlinks out as plain files so
// no reader (lockfiles, MCP configs, prompts, Dockerfiles) can be pointed
// outside the tree, and refuse the file transport (local paths, file:// submodules).
const CLONE_HARDENING = ['-c', 'core.symlinks=false', '-c', 'protocol.file.allow=never'];

// A ref reaches git as an argument: it must not look like an option and must be
// a name git would accept for a branch or tag.
function assertSafeRef(ref) {
    if (ref === undefined || ref === null || ref === '') return;   // no ref: default branch
    if (typeof ref !== 'string' || !ref || ref.length > 250 || ref.startsWith('-')
        || ref.includes('..') || ref.includes('@{') || /[\x00-\x20\x7f~^:?*\[\\]/.test(ref)) {
        throw new Error(`Invalid git ref: ${JSON.stringify(String(ref).slice(0, 80))}`);
    }
}

function buildCloneArgs(remoteUrl, ref, tmpDir, { noTags = false } = {}) {
    assertSafeRef(ref);
    const args = [...CLONE_HARDENING, 'clone', '--depth=1', '--single-branch'];
    if (noTags) args.push('--no-tags');
    if (ref) args.push('--branch', ref);
    args.push('--', remoteUrl, tmpDir);
    return args;
}

/**
 * Shallow-clone a GitHub repo to a temp directory.
 * Returns { dir, commitSha, ref, cleanup } — call cleanup() when done.
 *
 * @param {{ owner, repo, ref }} target
 * @param {{ token?: string, quiet?: boolean }} opts
 */
function cloneRepo(target, opts = {}) {
    const { owner, repo } = target;
    let { ref } = target;
    assertSafeRef(ref);   // before the temp dir exists

    // Token is passed via GIT_CONFIG env vars — never embedded in the URL or
    // command arguments where it could leak in process lists or error messages.
    const remoteUrl = `https://github.com/${owner}/${repo}.git`;

    // Never wait on a credential prompt: a private or missing repo should fail at once.
    const spawnEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: 'echo' };
    if (opts.token) {
        const b64 = Buffer.from(`x-access-token:${opts.token}`).toString('base64');
        spawnEnv.GIT_CONFIG_COUNT = '1';
        spawnEnv.GIT_CONFIG_KEY_0 = 'http.https://github.com/.extraHeader';
        spawnEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${b64}`;
    }

    if (target.refOrFolder) {
        // A failure here is left for the clone to report.
        const refs = spawnSync('git', lsRemoteArgs(remoteUrl), {
            stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8', timeout: 30_000, maxBuffer: LS_REMOTE_BUFFER, env: spawnEnv,
        });
        ref = resolveRef(refs.stdout || '', ref);
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `sbomix-${repo}-`));

    const args = buildCloneArgs(remoteUrl, ref, tmpDir);

    if (!opts.quiet) {
        process.stdout.write(`  Cloning ${owner}/${repo}${ref ? `@${ref}` : ''} …\n`);
    }

    const result = spawnSync('git', args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        encoding: 'utf8',
        timeout: 120_000,
        env: spawnEnv,
    });

    // git binary missing → spawn fails with ENOENT and status null. Catch it
    // before the generic handler, which would otherwise throw an empty message.
    if (result.error) {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
        if (result.error.code === 'ENOENT') throw new Error(GIT_MISSING_MSG);
        throw new Error(`git clone failed: ${result.error.message}`);
    }

    if (result.status !== 0) {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
        const stderr = (result.stderr || result.stdout || '').trim();

        // First, since git says "not found" for a missing repo too.
        if (stderr.includes('Remote branch') && stderr.includes('not found')) {
            throw new Error(`Ref '${ref}' not found in ${owner}/${repo}`);
        }
        if (stderr.includes('not found') || stderr.includes('Repository not found')) {
            throw new Error(`Repository not found: ${owner}/${repo}`);
        }
        throw new Error(`git clone of ${owner}/${repo} failed:\n${gitErrorDetail(stderr)}`);
    }

    // Resolve the exact commit SHA so we embed it in the SBOM
    const shaResult = spawnSync('git', ['-C', tmpDir, 'rev-parse', 'HEAD'], {
        stdio: ['ignore', 'pipe', 'pipe'],
        encoding: 'utf8',
    });
    const commitSha = shaResult.stdout?.trim() || undefined;

    const cleanup = () => {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    };

    return { dir: tmpDir, commitSha, ref, cleanup };
}

/**
 * Async version of cloneRepo — uses execFile so it doesn't block the event loop.
 * Used by scan workers. Accepts an AbortSignal to kill the git process immediately
 * when the job timeout fires — prevents clones from running past their deadline.
 *
 * @param {{ owner, repo, ref }} target
 * @param {{ token?: string, signal?: AbortSignal }} opts
 */
async function cloneRepoAsync(target, opts = {}) {
    const { owner, repo } = target;
    let { ref } = target;
    assertSafeRef(ref);   // before the temp dir exists
    const remoteUrl = `https://github.com/${owner}/${repo}.git`;

    // Never wait on a credential prompt: a private or missing repo should fail at once.
    const spawnEnv = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: 'echo' };
    if (opts.token) {
        const b64 = Buffer.from(`x-access-token:${opts.token}`).toString('base64');
        spawnEnv.GIT_CONFIG_COUNT   = '1';
        spawnEnv.GIT_CONFIG_KEY_0   = 'http.https://github.com/.extraHeader';
        spawnEnv.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${b64}`;
    }

    if (target.refOrFolder) {
        // A failure here is left for the clone to report.
        const refs = await execFileAsync('git', lsRemoteArgs(remoteUrl), {
            env: spawnEnv, timeout: 30_000, maxBuffer: LS_REMOTE_BUFFER, signal: opts.signal,
        }).catch(() => ({ stdout: '' }));
        ref = resolveRef(refs.stdout, ref);
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `sbomix-${repo}-`));
    const args   = buildCloneArgs(remoteUrl, ref, tmpDir, { noTags: true });

    try {
        await execFileAsync('git', args, { env: spawnEnv, timeout: 90_000, signal: opts.signal });
    } catch (err) {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
        if (err.code === 'ERR_ABORT' || err.name === 'AbortError') {
            throw new Error('Scan timed out — repository may be too large. Use the CLI for large repos.');
        }
        if (err.code === 'ENOENT') throw new Error(GIT_MISSING_MSG);
        const msg = (err.stderr || err.stdout || err.message || '').trim();
        // First, since git says "not found" for a missing repo too.
        if (msg.includes('Remote branch') && msg.includes('not found')) {
            throw new Error(`Ref '${ref}' not found in ${owner}/${repo}`);
        }
        if (msg.includes('not found') || msg.includes('Repository not found')) {
            throw new Error(`Repository not found: ${owner}/${repo}`);
        }
        if (err.killed || err.signal === 'SIGTERM') {
            throw new Error('Scan timed out — repository may be too large. Use the CLI for large repos.');
        }
        throw new Error(`Clone failed: ${msg.slice(0, 200)}`);
    }

    let commitSha;
    try {
        const { stdout } = await execFileAsync('git', ['-C', tmpDir, 'rev-parse', 'HEAD'], { timeout: 5_000 });
        commitSha = stdout.trim();
    } catch {}

    const cleanup = () => {
        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
    };

    return { dir: tmpDir, commitSha, ref, cleanup };
}

module.exports = { parseGitHubTarget, scanTarget, resolveRef, isGitHubTarget, cloneRepo, cloneRepoAsync, buildCloneArgs, assertSafeRef };
