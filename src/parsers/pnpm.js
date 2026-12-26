'use strict';

const fs = require('fs');
const yaml = require('yaml');
const { createComponent, unreadPart, parseIntegritySRI, LOGIN, UNKNOWN, EXACT } = require('../component');
const { installed, PACKAGE_NAME } = require('./npm');

/**
 * Parse pnpm-lock.yaml
 * Supports lockfileVersion 5.x (pnpm 3-7), 6.x (pnpm 8), and 9.x (pnpm 9+)
 */
function parsePnpmLock(filePath) {
    const text = fs.readFileSync(filePath, 'utf8');
    // Some locks (pnpm's own repo) have several documents.
    const docs = yaml.parseAllDocuments(text, { logLevel: 'error' });
    const components = docs.map((d) => d.toJS()).filter((d) => d && typeof d === 'object').flatMap(parseDocument);
    // With an error in the YAML (merge conflict markers, say) packages can be missing. pnpm's
    // own YAML reader can also take a file it didn't write for something else than ours does,
    // and it merges the halves of a conflict itself.
    if (docs.some((d) => d.errors.length || !isPlain(d)) || /\r(?!\n)/.test(text)
        || ['<<<<<<<', '=======', '>>>>>>>'].every((mark) => text.includes(mark))) components.push(unreadPart('npm'));
    return components;
}

// Without anchors, aliases, tags, merge keys, or keys that aren't text
function isPlain(doc) {
    let plain = true;
    const stop = () => {
        plain = false;
        return yaml.visit.BREAK;
    };
    yaml.visit(doc, {
        Alias: stop,
        Value: (_, node) => (node.anchor || node.tag ? stop() : undefined),
        Pair: (_, { key }) => (yaml.isScalar(key) && !['', '<<', '__proto__'].includes(asText(key.value)) ? undefined : stop()),
    });
    return plain;
}

function parseDocument(data) {
    const major = parseInt(String(data.lockfileVersion || '6'), 10);
    if (major >= 9) return parsePnpmV9(data);
    const { snapshots, importers } = data;   // an older format has no snapshots
    return [...parsePnpmV6(data, major < 6), ...(snapshots ? parsePnpmV9({ snapshots, importers }) : [])];
}

// ── v9 format (pnpm 9+) ────────────────────────────────────────────────────
// packages:  name@version → resolution metadata
// snapshots: name@version(peers) → resolved dependency graph. pnpm installs what is in here,
//            with the fields of its `packages` entry added.
// importers: workspace paths → direct dep specs
function parsePnpmV9(data) {
    const packages   = Object.entries(data.packages || {});
    const snapshots  = Object.entries(data.snapshots || {});
    const importers  = data.importers  || { '.': data };
    const components = [];
    const others     = [];
    const purlMap    = new Map();   // "name@version" → purl
    const compByKey  = new Map();

    // First pass: build components from packages, and from snapshots that say more than links
    const known = new Set(packages.map(([key]) => withoutPeers(key)));
    const more  = snapshots.filter(([key, snap]) => !known.has(withoutPeers(key)) || snap?.version || snap?.resolution);
    for (const [key, value] of [...packages, ...more]) {
        const pkg = value || {};
        const id  = splitKey(key);
        if (isLink(id.version)) id.version = undefined;
        const [{ name, version }, ...rest] = fromEntry(key, id, pkg);
        for (const other of rest) others.push(createComponent({ ...other, ecosystem: 'npm', scope: 'required' }));

        const integrity = pkg.resolution?.integrity;
        const hashes    = integrity ? parseIntegritySRI(integrity) : [];

        const comp = createComponent({
            name, version, ecosystem: 'npm', hashes,
            license: pkg.license || null,
            scope: 'required',
        });
        if (!compByKey.has(withoutPeers(key))) {
            purlMap.set(withoutPeers(key), comp.purl);
            compByKey.set(withoutPeers(key), comp);
        }
        components.push(comp);
    }
    // An alias has the whole key as its version.
    const purlOf = (name, version) => purlMap.get(`${name}@${withoutPeers(version)}`) || purlMap.get(withoutPeers(version));

    // Second pass: wire dependency edges from snapshots
    for (const [key, snap] of snapshots) {
        const deps = { ...snap?.dependencies, ...snap?.optionalDependencies };
        const comp = compByKey.get(withoutPeers(key));
        if (!comp) continue;

        for (const [depName, depVer] of Object.entries(deps)) {
            const depPurl = purlOf(depName, depVer);
            if (depPurl) comp.dependsOn.push(depPurl);
        }
    }

    markDevDeps(importers, components, purlOf);

    return [...components, ...others];
}

// ── v6 format (pnpm 8) and v5 (pnpm 3-7) ───────────────────────────────────
// packages: /name@version → resolution + dependencies (version strings), in v5 /name/version
// dependencies / devDependencies at root for direct deps
function parsePnpmV6(data, isV5) {
    const packages   = data.packages || {};
    const components = [];
    const others     = [];
    const purlMap    = new Map();   // "/name@version" → purl
    // An alias, and a package from git or another registry, has the whole key as its version.
    const purlOf     = (name, version) => purlMap.get(`/${name}${isV5 ? '/' : '@'}${version}`) || purlMap.get(version);

    // First pass: build all components
    for (const [key, value] of Object.entries(packages)) {
        const pkg = value || {};
        // Strip leading "/" from key
        const stripped = (isV5 ? fromV5Key(key) : key).replace(/^\//, '');
        const scope    = pkg.dev ? 'dev' : 'required';
        const [{ name, version }, ...rest] = fromEntry(stripped, pkg.name ? splitNamed(stripped, pkg) : splitKey(stripped), pkg);
        for (const other of rest) others.push(createComponent({ ...other, ecosystem: 'npm', scope }));

        const integrity = pkg.resolution?.integrity;
        const hashes    = integrity ? parseIntegritySRI(integrity) : [];

        const comp = createComponent({
            name, version, ecosystem: 'npm', hashes,
            license: pkg.license || null,
            scope,
        });
        purlMap.set(key, comp.purl);

        // Store raw dep refs for resolution in second pass
        comp._depRefs = Object.entries({ ...pkg.dependencies, ...pkg.optionalDependencies });

        components.push(comp);
    }

    // Second pass: resolve dep refs to purls
    for (const comp of components) {
        for (const [depName, depVer] of comp._depRefs) {
            const depPurl = purlOf(depName, asText(depVer));
            if (depPurl) comp.dependsOn.push(depPurl);
        }
        delete comp._depRefs;
    }

    // Catches cases pkg.dev wasn't set
    const importers = data.importers || {};
    markDevDeps(Object.keys(importers).length > 0 ? importers : { '.': data }, components, purlOf);

    return [...components, ...others];
}

// ── Helpers ────────────────────────────────────────────────────────────────

/**
 * Split "name@version" or "@scope/name@version" into { name, version }.
 * Handles peer dependency suffixes like "name@version(peer@ver)".
 */
function splitKey(key) {
    // Strip parenthesized peer suffixes: name@1.0.0(react@18.0.0) → name@1.0.0
    const clean = withoutPeers(key);

    // The first "@" after the name's own: the version can be a link with an "@" in it.
    const idx = clean.indexOf('@', 1);
    if (idx === -1) return { name: clean, version: undefined };
    return { name: clean.slice(0, idx), version: clean.slice(idx + 1) };
}

/**
 * Name and version of a pnpm 7-8 entry that has them as fields. The key of a git, tarball
 * or local dependency is a link. If it has an "@" (a leading one aside) it can hold a
 * name and version too, as in "npm.example.com/name@1.0.0": those have to be the same.
 */
function splitNamed(key, pkg) {
    const text    = (value) => asText(value).trim() || UNKNOWN;
    const name    = text(pkg.name);
    const version = text(pkg.version);
    const bare    = withoutPeers(key);
    const inKey   = /^(?:[^@]*\/)?((?:@[^/@]+\/)?[^/@]+@[^/@]+)$/.exec(bare);
    const isSame  = inKey ? inKey[1] === `${name}@${version}` : !/.@/s.test(bare);
    return { name, version: isSame ? version : UNKNOWN };
}

const isLink = (version) => /[/:]/.test(version);
const asText = (value) => (['string', 'number'].includes(typeof value) ? String(value) : '');

// "a@1.0.0(b@2.0.0(c@3.0.0))(d@4.0.0)" → "a@1.0.0"
function withoutPeers(key) {
    const text = asText(key).trim();
    let end = text.length, depth = 0;
    for (let i = end - 1; i >= 0 && (depth > 0 || text[i] === ')'); i--) {
        if (text[i] === ')') depth++;
        if (text[i] === '(' && --depth === 0) end = i;
    }
    return text.slice(0, end);
}

// "/@scope/name/1.2.3_react@17.0.2" → "/@scope/name@1.2.3", the key pnpm 8 uses. The peers
// come after a "/" in the oldest files. Other keys are links.
function fromV5Key(key) {
    return key.replace(/^([^/@]*\/(?:@[^/]+\/)?[^/]+)\/(\d+\.\d+\.\d+[^/_]*)(?:[/_].*)?$/s, '$1@$2');
}

/**
 * The packages an entry can install, the one pnpm takes first: from its source, then with
 * the version in its fields, then in its key. A key without a package name in it is a link,
 * and "token@host/x" is one too.
 * @returns {Array<{ name: string, version: string }>}
 */
function fromEntry(key, id, pkg) {
    const bare    = withoutPeers(key);
    const isNamed = pkg.name || !(LOGIN.test(bare) || /^[^/@]+@[^/:@]+\//.test(bare));
    const entry   = PACKAGE_NAME.test(id.name) && isNamed ? id : { name: UNKNOWN, version: UNKNOWN };
    const tarball = pkg.resolution?.tarball;
    const found   = installed({ ...entry, resolved: tarball });

    const inKey = splitKey(key).version;
    if (inKey && !isLink(inKey) && entry.version !== UNKNOWN) {
        const own = asText(pkg.version).trim() || (pkg.version ? UNKNOWN : '');
        if (own && own !== entry.version) found.splice(tarball ? 1 : 0, 0, { name: entry.name, version: EXACT.test(own) ? own : UNKNOWN });
        if (pkg.resolution?.type) found.unshift({ name: entry.name, version: UNKNOWN });   // git or a folder
    }
    return found.map(({ name, version }) => ({ name, version: version || UNKNOWN }));
}

/**
 * Mark the direct dev dependencies, except those that something shipped needs too.
 * @param {(name: string, version: string) => string|undefined} purlOf
 */
function markDevDeps(importers, components, purlOf) {
    const direct = (type) => Object.values(importers).flatMap((importer) => Object.entries(importer?.[type] || {}))
        .map(([name, spec]) => purlOf(name, asText(spec?.version ?? spec)));
    const needs = new Map();   // purl → purls, for a package with several sets of peers too
    for (const comp of components) {
        if (!needs.has(comp.purl)) needs.set(comp.purl, []);
        needs.get(comp.purl).push(comp.dependsOn);
    }

    const shipped = new Set([...direct('dependencies'), ...direct('optionalDependencies')]);
    for (const purl of shipped) {   // the set grows as it goes
        for (const dep of (needs.get(purl) || []).flat()) shipped.add(dep);
    }
    const dev = new Set(direct('devDependencies').filter((purl) => !shipped.has(purl)));
    for (const comp of components) {
        if (dev.has(comp.purl)) comp.scope = 'dev';
    }
}

module.exports = { parsePnpmLock };
