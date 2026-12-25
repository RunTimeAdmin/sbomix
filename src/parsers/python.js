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
const { createComponent, unreadPart, makePurl, UNKNOWN } = require('../component');

// ── poetry.lock ───────────────────────────────────────────────────────────────

function parsePoetryLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = parseToml(raw);
    const packages = data.package || [];

    // Build name->version map for dep resolution
    const nameToVersion = new Map();
    for (const pkg of packages) {
        nameToVersion.set(pkg.name.toLowerCase(), pkg.version);
    }

    return packages.map((pkg) => {
        const deps = pkg.dependencies || {};
        const dependsOn = Object.keys(deps)
            .filter((d) => d.toLowerCase() !== 'python')
            .map((d) => {
                const v = nameToVersion.get(d.toLowerCase()) || '*';
                return makePurl('pypi', d, v);
            });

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
const isOwnFolder = (target) => /^(?:file:)?\.{1,2}(?:$|[\\/[])/.test(target) && !/\.(?:whl|zip|tar|tgz)\b/i.test(target);

// ── Pipfile.lock ──────────────────────────────────────────────────────────────

function parsePipfileLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = JSON.parse(raw);
    const components = [];

    for (const [scope, pkgs] of [['required', data.default || {}], ['dev', data.develop || {}]]) {
        for (const [name, info] of Object.entries(pkgs)) {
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
    let isIncomplete = /[^\P{Cc}\s]/u.test(raw);   // control characters: not text, or not UTF-8

    for (const line of requirementLines(raw)) {
        if (PIP_OPTION.test(line) && !/\s-(?:[re]|-requirement|-editable)/.test(line)) continue;
        const target = line.replace(/^(?:-e|--editable)[\s=]*/, '');
        if (!target || isOwnFolder(target)) continue;

        const pkg = parseRequirement(target);
        if (pkg) components.push(createComponent({ ...pkg, ecosystem: 'pypi' }));
        else isIncomplete = true;   // "-r other.txt", or a line pip wouldn't take either
    }

    if (isIncomplete) components.push(unreadPart('pypi'));
    return components;
}

// Options that don't name a package to install.
const PIP_OPTION = /^-(?:[icf]|-(?:index-url|extra-index-url|no-index|constraint|find-links|no-binary|only-binary|prefer-binary|require-hashes|pre|trusted-host|use-feature)\b)/;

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
    if (/^\s*@/.test(rest)) return { name, version: UNKNOWN };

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
