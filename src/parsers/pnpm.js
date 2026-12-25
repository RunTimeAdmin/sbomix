'use strict';

const fs = require('fs');
const yaml = require('yaml');
const { createComponent, unreadPart, parseIntegritySRI, UNKNOWN } = require('../component');
const { installed, PACKAGE_NAME } = require('./npm');

/**
 * Parse pnpm-lock.yaml
 * Supports lockfileVersion 5.x (pnpm 3-7), 6.x (pnpm 8), and 9.x (pnpm 9+)
 */
function parsePnpmLock(filePath) {
    const docs = yaml.parseAllDocuments(fs.readFileSync(filePath, 'utf8'), { logLevel: 'error' });
    const data = mergeDocs(docs);
    const ver  = String(data.lockfileVersion || '6');
    const major = parseInt(ver.split('.')[0], 10);

    const components = major >= 9 ? parsePnpmV9(data) : parsePnpmV6(data, major < 6);
    // With an error in the YAML (merge conflict markers, say) packages can be missing.
    if (docs.some((d) => d.errors.length)) components.push(unreadPart('npm'));
    return components;
}

// A pnpm-lock.yaml is usually one YAML document, but some real locks (e.g.
// pnpm's own repo) concatenate multiple lockfileVersion documents. yaml.parse()
// throws on those ("Source contains multiple documents"), so parse them all and
// merge the maps — losing no packages, and never aborting the scan.
function mergeDocs(parsed) {
    const docs = parsed
        .map((d) => d.toJS())
        .filter((d) => d && typeof d === 'object');
    if (docs.length === 0) return {};
    if (docs.length === 1) return docs[0];

    const merged = {};
    for (const doc of docs) {
        for (const [k, v] of Object.entries(doc)) {
            if (v && typeof v === 'object' && !Array.isArray(v) && merged[k] && typeof merged[k] === 'object') {
                Object.assign(merged[k], v); // merge maps like packages / snapshots / importers
            } else if (merged[k] === undefined) {
                merged[k] = v;
            }
        }
    }
    return merged;
}

// ── v9 format (pnpm 9+) ────────────────────────────────────────────────────
// packages:  name@version → resolution metadata
// snapshots: name@version → resolved dependency graph
// importers: workspace paths → direct dep specs
function parsePnpmV9(data) {
    const packages   = data.packages   || {};
    const snapshots  = data.snapshots  || {};
    const importers  = data.importers  || { '.': data };
    const components = [];
    const others     = [];
    const purlMap    = new Map();   // "name@version" → purl

    // First pass: build components from packages map
    for (const [key, pkg] of Object.entries(packages)) {
        const id = splitKey(key);
        if (/[/:]/.test(id.version)) id.version = undefined;   // a link, not a version
        const { name, version, other } = fromTarball(id, pkg);
        if (other) others.push(other);

        const integrity = pkg.resolution?.integrity;
        const hashes    = integrity ? parseIntegritySRI(integrity) : [];

        const comp = createComponent({
            name, version, ecosystem: 'npm', hashes,
            license: pkg.license || null,
            scope: 'required',
        });
        purlMap.set(key, comp.purl);
        components.push(comp);
    }
    // An alias has the whole key as its version.
    const purlOf = (name, version) => purlMap.get(`${name}@${withoutPeers(version)}`) || purlMap.get(withoutPeers(version));

    // Build lookup index for O(1) component resolution in the next pass
    const compByKey = new Map(components.map(c => [`${c.name}@${c.version}`, c]));

    // Second pass: wire dependency edges from snapshots
    for (const [key, snap] of Object.entries(snapshots)) {
        const deps = { ...snap?.dependencies, ...snap?.optionalDependencies };
        const { name, version } = splitKey(key);
        const comp = compByKey.get(`${name}@${version}`);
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
    const refOf      = (name, version) => (version.startsWith('/') ? version : `/${name}${isV5 ? '/' : '@'}${version}`);

    // First pass: build all components
    for (const [key, value] of Object.entries(packages)) {
        const pkg = value || {};
        // Strip leading "/" from key
        const stripped = (isV5 ? fromV5Key(key) : key).replace(/^\//, '');
        const { name, version, other } = fromTarball(pkg.name ? splitNamed(stripped, pkg) : splitKey(stripped), pkg);
        if (other) others.push(other);

        const integrity = pkg.resolution?.integrity;
        const hashes    = integrity ? parseIntegritySRI(integrity) : [];

        const comp = createComponent({
            name, version, ecosystem: 'npm', hashes,
            license: pkg.license || null,
            scope: pkg.dev ? 'dev' : 'required',
        });
        purlMap.set(key, comp.purl);

        // Store raw dep refs for resolution in second pass
        comp._depRefs = Object.entries({ ...pkg.dependencies, ...pkg.optionalDependencies })
            .filter(([, v]) => typeof v === 'string').map(([n, v]) => refOf(n, v));

        components.push(comp);
    }

    // Second pass: resolve dep refs to purls
    for (const comp of components) {
        for (const ref of comp._depRefs) {
            const depPurl = purlMap.get(ref);
            if (depPurl) comp.dependsOn.push(depPurl);
        }
        delete comp._depRefs;
    }

    // Catches cases pkg.dev wasn't set
    const importers = data.importers || {};
    markDevDeps(Object.keys(importers).length > 0 ? importers : { '.': data }, components,
        (name, version) => purlMap.get(refOf(name, version)));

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
    const text    = (value) => (['string', 'number'].includes(typeof value) && String(value).trim()) || UNKNOWN;
    const name    = text(pkg.name);
    const version = text(pkg.version);
    const bare    = withoutPeers(key);
    const inKey   = /^(?:[^@]*\/)?((?:@[^/@]+\/)?[^/@]+@[^/@]+)$/.exec(bare);
    const isSame  = inKey ? inKey[1] === `${name}@${version}` : !/.@/s.test(bare);
    return { name, version: isSame ? version : UNKNOWN };
}

// "a@1.0.0(b@2.0.0(c@3.0.0))(d@4.0.0)" → "a@1.0.0"
function withoutPeers(key) {
    const text = String(key).trim();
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

// pnpm installs the tarball if the entry has one. `other` is the package the entry
// names, if that is not the same. A key without a package name in it is a link.
function fromTarball(id, pkg) {
    const entry = PACKAGE_NAME.test(id.name) ? id : { name: UNKNOWN, version: UNKNOWN };
    const [real, other] = installed({ ...entry, resolved: pkg.resolution?.tarball });
    return {
        name: real.name,
        version: real.version || UNKNOWN,
        other: other && createComponent({ ...other, ecosystem: 'npm', scope: pkg.dev ? 'dev' : 'required' }),
    };
}

/**
 * Mark the direct dev dependencies, except those that something shipped needs too.
 * @param {(name: string, version: string) => string|undefined} purlOf
 */
function markDevDeps(importers, components, purlOf) {
    const direct = (type) => Object.values(importers).flatMap((importer) => Object.entries(importer?.[type] || {}))
        .map(([name, spec]) => purlOf(name, String(spec?.version ?? spec)));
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
