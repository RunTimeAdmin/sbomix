'use strict';

/**
 * Agentic & operational context detection (AI BOM Pillar 4).
 *
 * Modern AI systems are not just weights — they are agents with authority. This
 * module captures the runtime scope an AI is granted, so an AI BOM can document
 * (and an auditor can review) the "Least Agency" posture per OWASP 2026 guidance:
 *
 *   • MCP server configs   — which tools/servers the model can call, and how
 *                            they authenticate.
 *   • Prompt files         — the system instructions that define core behavior
 *                            (a prompt-injection / behavior-tampering surface).
 *   • Execution boundaries — the aggregate scope of authority: filesystem reach,
 *                            shell access, network egress, tool count.
 *
 * Everything here is local and fast: config and prompt files are small and few.
 */

const fs   = require('fs');
const path = require('path');
const crypto = require('crypto');
const { text } = require('../component');

const SKIP_DIRS = new Set([
    'node_modules', '.git', 'vendor', 'dist', 'build',
    '__pycache__', '.venv', 'venv', '.tox', 'target', '.cache',
]);

// Files that commonly hold MCP server definitions
const MCP_CONFIG_NAMES = new Set([
    'mcp.json', '.mcp.json', 'claude_desktop_config.json',
    'mcp_config.json', 'mcp-servers.json',
]);
// Nested locations (relative path suffixes) also checked
const MCP_NESTED = [
    '.cursor/mcp.json', '.vscode/mcp.json', '.continue/config.json',
    '.claude/settings.json', '.claude/settings.local.json',
];

// System-prompt / agent-instruction files (behavior definition surface)
const PROMPT_EXACT = new Set([
    'claude.md', 'agents.md', 'agent.md', '.cursorrules', '.clinerules', '.windsurfrules',
    'system_prompt.txt', 'system_prompt.md', 'systemprompt.txt', 'system.md',
]);
const PROMPT_NESTED = ['.github/copilot-instructions.md'];
// Extension / glob-ish matches
const PROMPT_EXT = /\.(prompt|prompty)$/i;
const PROMPT_DIR = /(^|[\\/])prompts?[\\/]/i;

const MAX_PROMPT_BYTES = 256 * 1024;

// Commands that, as an MCP server entry, grant broad authority
const SHELL_COMMANDS    = new Set(['bash', 'sh', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh']);
const UNPINNED_RUNNERS  = new Set(['npx', 'uvx', 'pipx', 'bunx']);
const DANGER_FLAGS      = /--?(yolo|dangerously[-\w]*|no-?confirm|allow-?all|skip-?permissions|unsafe)/i;
const BROAD_FS_ROOTS    = new Set(['/', '~', '~/', 'c:\\', 'c:/', '/home', '/users', '/etc', '/var']);

function sha256File(filePath, maxBytes = MAX_PROMPT_BYTES) {
    try {
        const fd  = fs.openSync(filePath, 'r');
        const h   = crypto.createHash('sha256');
        const buf = Buffer.allocUnsafe(64 * 1024);
        let total = 0, n;
        try {
            while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
                total += n;
                if (total > maxBytes) { h.update(buf.subarray(0, n - (total - maxBytes))); break; }
                h.update(buf.subarray(0, n));
            }
        } finally { fs.closeSync(fd); }
        return h.digest('hex');
    } catch { return null; }
}

/** Single filesystem walk collecting agentic-relevant files. */
function walkAgentic(root, maxDepth = 4) {
    const mcpFiles = [];
    const promptFiles = [];

    // Nested well-known paths checked directly (cheap, deterministic)
    for (const rel of MCP_NESTED) {
        const p = path.join(root, rel);
        if (isFileInsideRoot(root, p)) mcpFiles.push(p);
    }
    for (const rel of PROMPT_NESTED) {
        const p = path.join(root, rel);
        if (isFileInsideRoot(root, p)) promptFiles.push(p);
    }

    (function walk(dir, depth) {
        if (depth > maxDepth) return;
        let entries;
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
            // A symlink can point outside the scanned repo (CLAUDE.md -> ~/.ssh/id_rsa).
            if (e.isSymbolicLink()) continue;
            const full = path.join(dir, e.name);
            if (e.isDirectory()) {
                if (!SKIP_DIRS.has(e.name)) walk(full, depth + 1);
                continue;
            }
            const lo = e.name.toLowerCase();
            if (MCP_CONFIG_NAMES.has(lo)) mcpFiles.push(full);
            else if (PROMPT_EXACT.has(lo) || PROMPT_EXT.test(lo) || PROMPT_DIR.test(full)) {
                promptFiles.push(full);
            }
        }
    })(root, 0);

    return { mcpFiles: dedupe(mcpFiles), promptFiles: dedupe(promptFiles) };
}

function dedupe(arr) { return [...new Set(arr)]; }

// True only for a regular file whose real path stays under root. Rejects a
// symlinked file and a file reached through a symlinked parent directory.
function isFileInsideRoot(root, p) {
    try {
        if (!fs.lstatSync(p).isFile()) return false;
        return fs.realpathSync(p).startsWith(fs.realpathSync(root) + path.sep);
    } catch { return false; }
}

// "pkg@1.2.3" -> "1.2.3"
const PACKAGE_ARG    = /^(?:--package=|-p=|--from=)?(?:npm:|jsr:)?(?:@[\w.-]+\/)?[\w.[\],-]+@(\d[\w.+-]*)$/;
const PACKAGE_RUNNER = /^(?:npx|uvx|pipx|bunx|npm|pnpm|yarn|bun|uv)(?:\.cmd|\.exe)?$/i;
const SUBCOMMAND     = /^(?:exec|dlx|x|tool|run)$/;
const FLAG           = /^(?:-y|--yes|-q|--quiet|-yq|-s|--silent|-p|--package|--from|--bun|--|--prefer-(?:off|on)line|--offline|--no-install|--no-cache|--refresh|--isolated|--[\w-]+=.*)$/;
const WITH_VALUE     = /^(?:--python|--with|--registry|--index|--index-url|--default-index|--cache|--cache-dir)$/;

// bash -c "npx 'pkg@1.2.3'" -> bash, -c, npx, pkg@1.2.3
const MAX_WORDS = 500;
function splitWords(args) {
    const words = [];
    for (const arg of args) {
        if (words.length >= MAX_WORDS) break;
        words.push(...arg.split(/\s+/, MAX_WORDS));
    }
    return words.map((word) => word.replace(/^["']|["']$/g, ''));
}

// The package is the first argument after the runner that isn't an option or its value.
// After an unknown option it can be that option's value, so there is no version.
function packageVersion(command, args) {
    const line = splitWords([command || '', ...args]);
    const runner = line.findIndex((a) => PACKAGE_RUNNER.test(a.split(/[\\/]/).pop()));
    if (runner < 0) return null;
    const rest = line.slice(runner + 1).filter((a) => !SUBCOMMAND.test(a));
    for (let i = 0; i < rest.length; i++) {
        if (!rest[i].startsWith('-') || /^(?:--package|-p|--from)=/.test(rest[i])) return PACKAGE_ARG.exec(rest[i])?.[1] || null;
        if (WITH_VALUE.test(rest[i])) i++;
        else if (!FLAG.test(rest[i]) && !rest[i + 1]?.startsWith('-')) return null;
    }
    return null;
}

const LOGIN_OPTION = /^--?[\w-]*(?:pass|pwd|token|secret|key|auth|cred)/i;

// True when an argument names a package with its version: pkg@1.2.3, pkg==1.2.3 or git+https://host/pkg@1.2.3
function isPinned(args) {
    const words = splitWords(args);
    return words.some((word, i) => {
        const option = /=./.test(words[i - 1]) ? '' : words[i - 1] ?? '';   // "--name=value" already has its value
        return (PACKAGE_ARG.test(word) || /==\d|^(?:--from=)?git\+.*@\d/.test(word)) && !LOGIN_OPTION.test(word) && !LOGIN_OPTION.test(option);
    });
}

// "https://host/path" -> "https://host"
function hostAddress(value) {
    const link = text(value) && URL.parse(value);
    return link && /^(https?|wss?):$/.test(link.protocol) ? `${link.protocol}//${link.host}` : null;
}

// A server named by its URL is listed by the host. The hash keeps two on one host apart.
function serverName(name) {
    const host = hostAddress(name);
    return host && host !== name ? `${host} (${crypto.createHash('sha256').update(name).digest('hex').slice(0, 8)})` : name;
}

// "/usr/bin/npx" -> "npx"
function programName(value) {
    const command = text(value) || '';
    const program = (/\.(exe|cmd|bat)$/i.test(command) ? command : command.trim().split(/\s/, 1)[0]).split(/[\\/]/).pop();
    return /^(?:[\w.+-]+|\(remote\))$/.test(program) ? program : null;
}

const MAX_AUTH_VARS = 100;

/**
 * What a report says about an MCP server: the program without its path, and the host.
 * The rest of the command line and the address are settings, and stay out.
 */
function reportable(server) {
    const { name, version, requiresAuth, authVars, authority, sourceFile } = server;
    return {
        name:      serverName(name),
        command:   programName(server.command),
        transport: /^[\w/-]{1,30}$/.test(text(server.transport) ?? '') ? server.transport : (server.url ? 'http/sse' : 'stdio'),
        url:       hostAddress(server.url),
        authVars:  [authVars].flat().slice(0, MAX_AUTH_VARS).filter(text).map((v) => v.split('=', 1)[0]),
        version, requiresAuth, authority, sourceFile,
    };
}

/**
 * Parse an MCP config file into a normalized server list.
 * Handles both { mcpServers: {...} } and { servers: {...} } shapes.
 */
function parseMCPConfig(filePath) {
    let json;
    try { json = JSON.parse(fs.readFileSync(filePath, 'utf8')); } catch { return []; }
    const block = json?.mcpServers || json?.servers || {};
    const servers = [];

    for (const [key, cfg] of Object.entries(block)) {
        if (!cfg || typeof cfg !== 'object') continue;
        const name    = key.toWellFormed();
        const url     = text(cfg.url);
        const command = text([cfg.command].flat()[0]) || (url ? '(remote)' : null);
        const args    = Array.isArray(cfg.args) ? cfg.args.filter((a) => typeof a !== 'object').map(String) : [];
        const env     = cfg.env && typeof cfg.env === 'object' ? Object.keys(cfg.env) : [];
        const transport = url ? text(cfg.type) : 'stdio';

        // Auth signals: env keys that look like secrets, or a header/authorization block
        const authVars = env.filter(k => /(_API_KEY|_TOKEN|_SECRET|PASSWORD|CREDENTIAL)/i.test(k));
        const requiresAuth = authVars.length > 0 || !!cfg.headers || !!cfg.authorization;

        // Authority analysis
        const argStr   = args.join(' ');
        const isShell  = command && SHELL_COMMANDS.has(path.basename(String(command)).toLowerCase());
        const runner   = command && UNPINNED_RUNNERS.has(path.basename(String(command)).toLowerCase());
        const unpinned = runner && !isPinned(args);
        const danger   = DANGER_FLAGS.test(argStr);
        const fsRoots  = args.filter(a => BROAD_FS_ROOTS.has(String(a).toLowerCase()));
        const isFilesystem = /filesystem|@modelcontextprotocol\/server-filesystem|fs-server/i.test(name + ' ' + argStr);

        servers.push(reportable({
            name, command, transport, url,
            version: packageVersion(command, args),
            requiresAuth, authVars,
            authority: {
                shellAccess:      !!isShell,
                unpinnedSource:   !!unpinned,
                dangerFlags:      !!danger,
                broadFilesystem:  isFilesystem || fsRoots.length > 0,
                filesystemRoots:  fsRoots,
            },
            sourceFile: filePath,
        }));
    }
    return servers;
}

/**
 * Detect all agentic context under a project root.
 * @returns {{ mcpServers, prompts, boundaries }}
 */
function detectAgenticContext(root, { maxDepth = 4, promptSnippets = false } = {}) {
    const { mcpFiles, promptFiles } = walkAgentic(root, maxDepth);

    const mcpServers = [];
    for (const f of mcpFiles) mcpServers.push(...parseMCPConfig(f));

    const prompts = promptFiles.map((fp) => processPromptFile(fp, promptSnippets));

    // Aggregate execution boundary across all MCP servers (Least Agency view)
    const boundaries = summarizeBoundaries(mcpServers);

    return { mcpServers, prompts, boundaries };
}

function summarizeBoundaries(servers) {
    const b = {
        toolServers:       servers.length,
        shellAccess:       servers.some(s => s.authority.shellAccess),
        broadFilesystem:   servers.some(s => s.authority.broadFilesystem),
        unpinnedServers:   servers.filter(s => s.authority.unpinnedSource).map(s => s.name),
        dangerFlagServers: servers.filter(s => s.authority.dangerFlags).map(s => s.name),
        remoteServers:     servers.filter(s => s.transport !== 'stdio').map(s => s.name),
        unauthenticated:   servers.filter(s => !s.requiresAuth).map(s => s.name),
    };
    // Least Agency score: starts at 100, each broad grant deducts
    let score = 100;
    if (b.shellAccess)              score -= 30;
    if (b.broadFilesystem)         score -= 25;
    score -= Math.min(20, b.unpinnedServers.length * 10);
    score -= Math.min(15, b.dangerFlagServers.length * 15);
    score -= Math.min(10, b.remoteServers.length * 5);
    b.leastAgencyScore = Math.max(0, score);
    return b;
}

function safeSize(fp) { try { return fs.statSync(fp).size; } catch { return null; } }

// The snippet copies file text into the AI-BOM, so it is opt-in only.
function processPromptFile(fp, includeSnippet) {
    try {
        const fd  = fs.openSync(fp, 'r');
        const buf = Buffer.allocUnsafe(MAX_PROMPT_BYTES);
        let n;
        try { n = fs.readSync(fd, buf, 0, MAX_PROMPT_BYTES, 0); }
        finally { fs.closeSync(fd); }
        const h = crypto.createHash('sha256');
        h.update(buf.subarray(0, n));
        const out = {
            path:      fp,
            name:      path.basename(fp),
            sha256:    h.digest('hex'),
            sizeBytes: safeSize(fp),
        };
        if (includeSnippet) out.snippet = buf.toString('utf8', 0, Math.min(n, 400)).replace(/\s+/g, ' ').trim();
        return out;
    } catch {
        return { path: fp, name: path.basename(fp), sha256: null, sizeBytes: null };
    }
}

module.exports = { detectAgenticContext, parseMCPConfig, reportable, serverName, programName, packageVersion, sha256File };
