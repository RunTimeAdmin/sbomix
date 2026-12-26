'use strict';

/**
 * Python lock file parser.
 * Handles: poetry.lock (TOML), Pipfile.lock (JSON), requirements.txt (best-effort).
 *
 * requirements.txt WARNING: it is NOT a lock file — no transitive deps are
 * captured unless it was produced by `pip freeze`. We parse it but flag it.
 */

const fs = require('fs');
const { parse: parseToml } = require('smol-toml');
const { createComponent, unreadPart, makePurl, LOGIN, UNKNOWN } = require('../component');

// ── poetry.lock ───────────────────────────────────────────────────────────────

function parsePoetryLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = parseToml(raw);
    const packages = data.package || [];

    // Build name->purl map for dep resolution. For Python, "Typing_Extensions" is "typing-extensions".
    const normalName = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');
    const nameToPurl = new Map();
    for (const pkg of packages) {
        nameToPurl.set(normalName(pkg.name), makePurl('pypi', pkg.name, pkg.version));
    }

    return packages.map((pkg) => {
        const deps = pkg.dependencies || {};
        const dependsOn = Object.keys(deps)
            .filter((d) => d.toLowerCase() !== 'python')
            .map((d) => nameToPurl.get(normalName(d)))
            .filter(Boolean);   // an optional one that isn't installed has no entry

        const licenses = [];
        if (pkg.license) licenses.push(pkg.license);

        return createComponent({
            name: pkg.name,
            version: pkg.version,
            ecosystem: 'pypi',
            scope: pkg.optional ? 'optional' : 'required',
            licenses,
            description: pkg.description || '',
            homepage: (pkg.homepage) || '',
            dependsOn,
        });
    });
}

// A folder of the project itself, like "." or "../lib[dev]", and not an archive in one.
const isOwnFolder = (target) => /^(?:file:)?\.{1,2}(?:$|[\\/[])/.test(target) && !/\.(?:whl|zip|tar|t[gbxl]z)\b/i.test(target);

// ── Pipfile.lock ──────────────────────────────────────────────────────────────

function parsePipfileLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = JSON.parse(raw);
    const components = [];

    // A project can have categories of its own, next to "default" and "develop".
    const scopes = { __proto__: null, default: 'required', develop: 'dev' };
    for (const [category, pkgs] of Object.entries(data)) {
        if (category === '_meta') continue;
        const scope = scopes[category] || 'optional';
        for (const [name, info] of Object.entries(pkgs || {})) {
            if (name === '_meta') continue;
            if (!info.version && isOwnFolder(info.path || '')) continue;
            const version = /^={2,3}([\w.+!-]+)$/.exec(info.version)?.[1] || UNKNOWN;

            const hashes = (info.hashes || []).map((h) => {
                const m = h.match(/^(sha\d+):(.+)$/i);
                if (!m) return null;
                const algMap = { sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
                return { alg: algMap[m[1].toLowerCase()] || m[1].toUpperCase(), content: m[2] };
            }).filter(Boolean);

            components.push(createComponent({
                name,
                version,
                ecosystem: 'pypi',
                scope,
                hashes,
            }));
        }
    }

    return components;
}

// ── requirements.txt (best-effort) ───────────────────────────────────────────

function parseRequirementsTxt(filePath) {
    console.warn('[sbomix] requirements.txt is not a lock file — transitive deps will be missing. '
        + 'Use poetry.lock or Pipfile.lock for complete SBOM coverage.');

    const raw = fs.readFileSync(filePath, 'utf8');
    const components = [];
    // Control characters mean it isn't text, or not UTF-8. pip also takes an encoding from a
    // comment in the first two lines.
    const [, encoding = 'utf-8'] = raw.split('\n', 2).map((l) => /^#[^]*?coding[:=]\s*([-\w.]+)/.exec(l)).find(Boolean) || [];
    let isIncomplete = /[^\P{Cc}\s]/u.test(raw) || !/^(?:utf[-_]?8|ascii)$/i.test(encoding);

    for (const line of requirementLines(raw)) {
        if (isOptionLine(line)) continue;
        const target = line.replace(/^(?:-e|--editable)[\s=]*/, '');
        if (!target || isOwnFolder(target)) continue;

        const pkg = parseRequirement(target);
        if (pkg) components.push(createComponent({ ...pkg, ecosystem: 'pypi' }));
        else isIncomplete = true;   // "-r other.txt", or a line pip wouldn't take either
    }

    if (isIncomplete) components.push(unreadPart('pypi'));
    return components;
}

// Options that don't name a package to install. pip takes shortened ones as well, so any other
// can be "-r" or "-e".
const PIP_OPTION = /^-(?:[icf]|-(?:index-url|extra-index-url|no-index|constraint|find-links|no-binary|only-binary|prefer-binary|require-hashes|no-require-hashes|pre|all-releases|only-final|trusted-host|use-feature)(?:=|$))/;

function isOptionLine(line) {
    // pip reads these like a shell does: "-r" and \-r are -r
    return line.startsWith('-')
        && line.replace(/["'\\]/g, '').split(/\s+/).every((word) => !word.startsWith('-') || PIP_OPTION.test(word));
}

// The lines as pip reads them: one that ends in "\" goes on in the next, "#" starts a comment.
function requirementLines(text) {
    const lines = [];
    let start = '';
    for (const line of text.split(/\r\n|[\n\r\v\f\u2028\u2029]/)) {
        const isComment = /^\s*#/.test(line);
        if (line.endsWith('\\') && !isComment) {
            start += line.slice(0, -1);
            continue;
        }
        lines.push(start + (isComment ? ` ${line}` : line));
        start = '';
    }
    return [...lines, start].map((line) => line.split(/(?:^|\s)#/, 1)[0].trim()).filter(Boolean);
}

/**
 * "name[extra]==1.2.3; marker", "name @ link" or a link with "#egg=name". Only "==" says
 * what gets installed: "<5.4" is anything but 5.4.
 * @returns {{ name: string, version: string } | null} null: not a requirement
 */
function parseRequirement(text) {
    const [, name, rest] = /^(\w[\w.-]*)(?:\s*\[[^\]]*\])?(.*)$/s.exec(text) || [];
    if (!name) return null;
    if (/^\s*@/.test(rest)) return LOGIN.test(text) ? null : { name, version: UNKNOWN };

    const specs = rest.split(/;|\s-/, 1)[0].replace(/[\s()]/g, '').split(',').filter(Boolean);
    if (!specs.every((spec) => /^(?:[~!<>]=|={1,3}|[<>])[\w.*+!=-]+$/.test(spec))) {
        const egg = text.includes('://') && /[#&]egg=(\w[\w.-]*)/.exec(text);
        return egg ? { name: egg[1], version: UNKNOWN } : null;
    }
    // conda writes "name=1.2.3=build"
    const pin = specs.map((spec) => /^={1,3}([\w.+!-]+)(?:=.*)?$/.exec(spec)).find(Boolean);
    return { name, version: pin ? pin[1] : UNKNOWN };
}

module.exports = { parsePoetryLock, parsePipfileLock, parseRequirementsTxt };
