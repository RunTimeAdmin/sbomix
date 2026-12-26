'use strict';

/**
 * Go modules parser: go.mod, with the hashes from go.sum.
 *
 * Since Go 1.17, go.mod lists every module the build needs, at the version it uses.
 * Before that it leaves out most indirect ones, so those come from go.sum. That file
 * can also hold versions the build no longer uses.
 */

const fs = require('fs');
const path = require('path');
const { createComponent, unreadPart, UNKNOWN } = require('../component');

/**
 * Parse a directory containing go.mod and optionally go.sum.
 * @param {string} dir - directory containing go.mod
 */
function parseGoModules(dir) {
    const modPath = path.join(dir, 'go.mod');
    const sumPath = path.join(dir, 'go.sum');

    if (!fs.existsSync(modPath)) return [];

    const mod = parseGoMod(modPath);
    // go.mod was found by a walk that skips symlinks; go.sum is opened by name, so check it too.
    const sumIsFile = (() => { try { return fs.lstatSync(sumPath).isFile(); } catch { return false; } })();
    const sum = sumIsFile ? parseGoSum(sumPath) : { hashes: new Map(), isOdd: true };

    const modules = new Map();   // "path@version" → { name, version }
    const add = (name, version) => modules.set(`${name}@${version}`, { name, version });

    for (const [name, version] of mod.requires) {
        const other = mod.replaces.get(`${name}@${version}`) || mod.replaces.get(name);
        if (!other) add(name, version);
        else if (other.version) add(other.name, other.version);
        // Replaced by a folder: one of the project's own modules, or a changed copy of
        // someone else's. People write v0.0.0 for a module that has no release.
        else if (version !== 'v0.0.0' && !isOwnModule(name, mod.name)) add(name, UNKNOWN);
    }

    let isOdd = mod.isOdd;
    const minor = /^1\.(\d+)/.exec(mod.go);
    if (!minor || Number(minor[1]) < 17) {
        const listed = new Set(mod.requires.map(([name]) => name));
        isOdd ||= sum.isOdd && modules.size > 0;
        for (const key of sum.hashes.keys()) {
            const at = key.lastIndexOf('@');
            if (!listed.has(key.slice(0, at))) add(key.slice(0, at), key.slice(at + 1));
        }
        // A module that comes from a folder isn't in go.sum.
        for (const { from, version } of mod.replaces.values()) {
            if (!version && !listed.has(from) && !isOwnModule(from, mod.name)) add(from, UNKNOWN);
        }
    }

    const components = [...modules].map(([key, { name, version }]) => createComponent({
        name,
        version,
        ecosystem: 'golang',
        // h1: is the SHA-256 of the list of files in the module's zip
        hashes: (sum.hashes.get(key) || []).map((h) => ({ alg: 'SHA-256', content: h.replace(/^h1:/, '') })),
    }));
    if (isOdd) components.push(unreadPart('golang'));
    return components;
}

// In the same repository as the main module, going by the path. Go can't download a module
// without a dot in the first part of its path, so that is a local one too.
function isOwnModule(name, main) {
    const parts = main.split('/');
    const repo  = parts.slice(0, /^(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|gitea\.com|git\.sr\.ht|golang\.org)$/.test(parts[0]) ? 3 : 2).join('/');
    return !name.split('/', 1)[0].includes('.') || `${name}/`.startsWith(`${repo}/`);
}

function parseGoMod(filePath) {
    // isOdd: there are lines Go wouldn't accept, so modules can be missing
    const mod = { name: '', go: '', requires: [], replaces: new Map(), isOdd: false };

    const read = (verb, args) => {
        const arrow = args.indexOf('=>');
        if (verb === 'go') mod.go = args[0] || '';
        else if (verb === 'module') mod.name = args[0] || '';
        else if (verb === 'require' && args.length === 2 && /^v\d/.test(args[1])) mod.requires.push(args);
        else if (verb === 'replace' && arrow > 0) {
            const [name, version] = args.slice(arrow + 1);
            mod.replaces.set(args.slice(0, arrow).join('@'), { from: args[0], name, version });
        } else if (!/^(?:exclude|retract|toolchain|godebug|tool|ignore)$/.test(verb)) mod.isOdd = true;
    };

    let block = '';   // the verb of "require ("
    for (const line of fs.readFileSync(filePath, 'utf8').replace(/^\ufeff/, '').split('\n')) {
        const words = (line.split('//', 1)[0].match(/"[^"]*"|`[^`]*`|[()]|[^\s()]+/g) || [])
            .map((word) => word.replace(/^["`]|["`]$/g, ''));
        if (words.length === 0) continue;
        if (block && words[0] === ')') block = '';
        else if (block) read(block, words);
        else if (words[1] === '(' && words.length === 2) block = words[0];
        else if (words[1] !== '(' || words[2] !== ')') read(words[0], words.slice(1));
    }
    if (block) mod.isOdd = true;
    return mod;
}

// Lines are "path version h1:hash", and "path version/go.mod h1:hash" for a module's go.mod,
// which Go also reads for versions it doesn't use.
function parseGoSum(filePath) {
    const hashes = new Map();
    let isOdd = false;
    for (const line of fs.readFileSync(filePath, 'utf8').split('\n')) {
        const parts = line.trim().split(/\s+/);
        if (parts.length !== 3) {
            isOdd ||= parts[0] !== '';
            continue;
        }
        const [name, version, hash] = parts;
        if (version.endsWith('/go.mod')) continue;
        const key = `${name}@${version}`;
        if (!hashes.has(key)) hashes.set(key, []);
        hashes.get(key).push(hash);
    }
    return { hashes, isOdd };
}

module.exports = { parseGoModules };
