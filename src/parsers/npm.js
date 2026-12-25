'use strict';

/**
 * npm lock file parser.
 * Handles: package-lock.json (lockfileVersion 1, 2, 3), yarn.lock v1.
 *
 * Transitive accuracy strategy:
 *   - v3/v2: flat `packages` map — path structure encodes the hoisted tree.
 *     We reconstruct which package depends on which by resolving each dep name
 *     upward through the path hierarchy (mirrors Node's require() resolution).
 *   - v1: recursive `dependencies` tree — walk it depth-first.
 *   - yarn v1: flat map keyed by "name@range" — build a name->version index,
 *     then resolve requires.
 */

const fs = require('fs');
const yaml = require('yaml');
const { createComponent, makePurl, UNKNOWN, EXACT } = require('../component');

// ── package-lock.json ─────────────────────────────────────────────────────────

function parsePackageLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = JSON.parse(raw);
    if (!data.packages) return parseV1(data);
    // npm 7 and later read `packages` whatever the version says, npm 6 reads `dependencies`.
    return data.lockfileVersion >= 2 ? parseV3(data) : [...parseV3(data), ...parseV1(data)];
}

const PACKAGE_NAME = /^(?:@[\w.~-]+\/)?[\w.~!*'()-]+$/;

// v3 (and v2 which also has packages)
function parseV3(data) {
    const packages = data.packages || {};
    // Build path -> component map (path used for dependency resolution)
    const byPath = new Map();
    const others = [];

    for (const [path, pkg] of Object.entries(packages)) {
        if (path === '' || (pkg.link && !pkg.version)) continue;   // a link to a workspace has no version
        // Extract canonical name: last segment after "node_modules/"
        const parts = path.split('node_modules/').filter(Boolean);
        const folder = parts[parts.length - 1].replace(/\/$/, '');
        const isInstalled = path.includes('node_modules/');   // and not one of the project's own
        // An installed package has its own `name` here when it is an alias.
        const alias = isInstalled && pkg.name && pkg.name !== folder ? pkg.name : undefined;
        const isOdd = isInstalled && ![folder, alias ?? folder].every((n) => typeof n === 'string' && PACKAGE_NAME.test(n));
        const [{ name, version }, other] = installed({
            name: folder,
            alias: isOdd ? undefined : alias,
            version: isOdd ? UNKNOWN : pkg.version,
            resolved: pkg.resolved,
        });
        if (!version && !isInstalled) continue;

        if (byPath.has(path)) continue; // dedupe hoisted copies
        const scope = pkg.dev ? 'dev' : (pkg.optional ? 'optional' : 'required');
        if (other) others.push(createComponent({ ...other, ecosystem: 'npm', scope }));

        const comp = createComponent({
            name,
            version: version || UNKNOWN,
            ecosystem: 'npm',
            scope,
            integrity: pkg.integrity || '',
            licenses: normLicense(pkg.license),
            description: pkg.description || '',
            homepage: pkg.homepage || '',
        });
        // Stash for graph resolution
        comp._requires = {
            ...(pkg.dependencies || {}),
            ...(pkg.optionalDependencies || {}),
        };
        byPath.set(path, comp);
    }
    linkPackages(byPath);

    return [...byPath.values(), ...others];
}

/**
 * Resolve the names in `_requires` to purls the way Node does: the nearest node_modules
 * folder that has the package, going up from its own.
 */
function linkPackages(byPath) {
    const folderOf = (path) => path.slice(0, path.lastIndexOf('node_modules/'));
    const folders  = new Set([...byPath.keys()].filter((path) => path.includes('node_modules/')).map(folderOf));

    for (const [path, comp] of byPath) {
        const above = [];   // "node_modules/a/", ..., "": those with a node_modules folder
        // No system has paths this long, and going up one takes time.
        for (let dir = path.length > 4096 ? '' : `${path}/`; ; dir = dir.slice(0, dir.lastIndexOf('/', dir.length - 2) + 1)) {
            if (folders.has(dir)) above.push(dir);
            if (!dir) break;
        }
        for (const depName of Object.keys(comp._requires)) {
            const dir = above.find((d) => byPath.has(`${d}node_modules/${depName}`));
            if (dir !== undefined) comp.dependsOn.push(byPath.get(`${dir}node_modules/${depName}`).purl);
        }
        delete comp._requires;
    }
}

// v1: nested dependencies tree
function parseV1(data) {
    const results = [];
    const byPath  = new Map();
    walkV1(data.dependencies || {}, results, byPath, '');
    linkPackages(byPath);
    return results;
}

function walkV1(deps, out, byPath, folder) {
    for (const [name, pkg] of Object.entries(deps)) {
        const [real, other] = installed({ name, version: pkg.version, resolved: pkg.resolved });
        const path = `${folder}node_modules/${name}`;
        if (pkg.dependencies) walkV1(pkg.dependencies, out, byPath, `${path}/`);
        const scope = pkg.dev ? 'dev' : (pkg.optional ? 'optional' : 'required');
        if (other) out.push(createComponent({ ...other, ecosystem: 'npm', scope }));

        const comp = createComponent({
            name: real.name,
            version: real.version || UNKNOWN,
            ecosystem: 'npm',
            scope,
            integrity: pkg.integrity || '',
            licenses: normLicense(pkg.license),
        });
        if (!byPath.has(path)) {
            comp._requires = pkg.requires || {};
            byPath.set(path, comp);
        }
        out.push(comp);
    }
}

// ── yarn.lock v1 ──────────────────────────────────────────────────────────────

function parseYarnLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    // Yarn Berry (v2+) lockfiles are YAML and start with a __metadata block.
    const first = raw.replace(/^\ufeff/, '').split('\n').find((l) => l.trim() && !l.startsWith('#'));
    if (first?.startsWith('__metadata:')) {
        try {
            return parseYarnBerry(raw);
        } catch {
            // Its entries are listed as not checked below.
        }
    }
    return parseYarnV1(raw);
}

// ── yarn.lock v2+ (Berry) ─────────────────────────────────────────────────────
// Berry lockfiles are YAML: each top-level key is one or more descriptors
// ("pkg@npm:^1.0.0, pkg@npm:^1.2.0") mapping to a resolved entry with `version`
// and `resolution` (e.g. "@scope/pkg@npm:1.2.3"). We derive name+version from
// the resolution and skip the project's own workspace packages.
function parseYarnBerry(raw) {
    const data = yaml.parse(raw, { logLevel: 'error' }) || {};
    // Yarn 1 can read YAML too, and only ignores a file with this block filled in.
    if (!data.__metadata?.version) throw new Error('not a Yarn Berry lock file');
    const components = [];
    const seen = new Set();

    for (const [descriptor, entry] of Object.entries(data)) {
        if (descriptor === '__metadata') continue;
        const resolution = String(entry?.resolution || descriptor);
        if (/^@?[^@]+@workspace:/.test(resolution)) continue; // local package, not a dependency

        // "name@<protocol>:..." → name (handles scoped names like @angular/compiler)
        const m = resolution.match(/^(@?[^@]+)@([a-z]+):([^:]*)/);
        const name = m ? m[1] : UNKNOWN;
        // Berry writes a `resolution` with the same version, and no `resolved`.
        const isPlain = m && entry?.resolution && !entry.resolved
            && (m[2] !== 'npm' || (EXACT.test(m[3]) && m[3] === entry.version));
        const version = (isPlain && entry.version) || UNKNOWN;

        const key = `${name}@${version}`;
        if (seen.has(key)) continue;
        seen.add(key);

        components.push(createComponent({ name, version: String(version), ecosystem: 'npm' }));
    }
    return components;
}

// An entry as yarn writes it: the header, the fields, the dependencies. Yarn reads other
// layouts too, often not the way they look, so an entry with anything else in it (an
// escape, a comment, a blank line) counts as not checked.
const YARN_WORD  = String.raw`(?:"[^"\\\p{Cc}]*"|(?!true|false)[a-zA-Z/.-][^\s":\\,]*)`;
const YARN_ENTRY = new RegExp(`^${YARN_WORD}(?:, ${YARN_WORD})*:`
    + `(?:\n {2}(?:name|version|resolved|integrity|uid|registry) ${YARN_WORD})+`
    + `(?:\n {2}(?:dependencies|optionalDependencies):(?:\n {4}${YARN_WORD} ${YARN_WORD})+)*$`, 'u');

function parseYarnV1(raw) {
    // An entry goes on until the next line that starts with something other than a space
    // or a comment. Empty lines and comments after it are not part of it, but a line of
    // spaces is: it can make yarn ignore the whole file.
    const entries = raw.replace(/^\ufeff/, '').replace(/\r\n/g, '\n').split(/\n(?=[^\s#])/)
        .map((entry) => entry.split('\n'))
        .map((lines) => lines.slice(0, lines.findLastIndex((l) => l && !l.startsWith('#')) + 1))
        .filter((lines) => lines.length);
    const nameToComp = new Map(); // canonical "name@version" -> comp

    const parsed = entries.flatMap((lines) => {
        const names = lines[0].replace(/:$/, '').split(', ').map((s) => s.replace(/^"|"$/g, ''));
        // A name always has a range. "__metadata" would make yarn 1 ignore the whole file.
        const isPlain = YARN_ENTRY.test(lines.join('\n')) && names.every((n) => n.indexOf('@', 1) > 0);
        // Yarn takes the last one if a field is there twice.
        const field = (key) => (lines.findLast((l) => l.startsWith(`  ${key} `)) || '').slice(key.length + 3).replace(/^"|"$/g, '');

        const requiresStart = lines.indexOf('  dependencies:');
        const requires = {};
        if (requiresStart !== -1) {
            for (let i = requiresStart + 1; i < lines.length; i++) {
                const m = lines[i].match(/^ {4}"?([^"\s]+)"? "?([^"]+)"?$/);
                if (!m) break;
                requires[m[1]] = m[2];
            }
        }

        const version = field('version') || UNKNOWN;
        const resolved = field('resolved');
        const integrity = field('integrity');
        return names.flatMap((pattern, i) => {
            // "alias@npm:name@range" for an alias
            const [, name, range] = /^(@?[^@]*)@?(?:npm:)?(.*)$/s.exec(pattern.replace(/^@?[^@]+@npm:(?=@?[^@]+@)/, ''));
            let pkgs = [{ name, version: UNKNOWN }];
            // Without `resolved`, yarn looks up the name@range again.
            if (isPlain && resolved) pkgs = installed({ name, version, resolved });
            else if (isPlain && EXACT.test(range)) pkgs[0].version = range;
            else if (isPlain && /^(?:file|link):/.test(range)) pkgs[0].version = version;
            // In "name@https://..." the name is only the folder's: the link has the package's.
            if (pkgs[1] && /^https?:/.test(range)) pkgs = pkgs[0].version === version ? [pkgs[0]] : [pkgs[0], { name, version: UNKNOWN }];
            return pkgs.map((pkg, k) => ({
                ...(PACKAGE_NAME.test(pkg.name) ? pkg : { name: UNKNOWN, version: UNKNOWN }),
                integrity: k ? '' : integrity,
                requires: i || k ? {} : requires,
                _names: k ? [] : [pattern],
            }));
        });
    });

    // Build name@range -> package lookup (for resolving requires)
    const byRange = new Map();
    for (const p of parsed) {
        for (const n of p._names) {
            byRange.set(n, p);
        }
    }

    const components = [];
    for (const p of parsed) {
        const key = `${p.name}@${p.version}`;
        if (nameToComp.has(key)) continue;

        const dependsOn = Object.entries(p.requires).map(([depName, depRange]) => {
            const dep = byRange.get(`${depName}@${depRange}`) || unalias(depName, depRange);
            return makePurl('npm', dep.name, dep.version);
        });

        const comp = createComponent({
            name: p.name,
            version: p.version,
            ecosystem: 'npm',
            integrity: p.integrity,
            dependsOn,
        });
        nameToComp.set(key, comp);
        components.push(comp);
    }
    return components;
}

// ── helpers ───────────────────────────────────────────────────────────────────

// "colors": "npm:chalk@5.6.1" installs chalk under the name colors.
function unalias(name, version) {
    const m = /^npm:(@?[^@]+)@(.+)$/.exec(version);
    return m ? { name: m[1], version: m[2] } : { name, version };
}

/**
 * The package a lock entry installs. npm and yarn take what `resolved` points to,
 * whatever name and version the entry gives. If those are another package's, it is
 * second in the list: that one can be installed from the cache, by its checksum.
 *
 * @param {{ name: string, alias?: string, version?: string, resolved?: string }} entry
 *        name: the folder it is installed in; alias: the entry's own `name`, if different
 * @returns {Array<{ name: string, version?: string }>} one package, or two
 */
function installed({ name, alias, version, resolved }) {
    const entry = alias ? { name: alias, version } : unalias(name, version);
    if (!resolved) return [entry];
    const real   = fromLink(resolved, name, entry);
    const isSame = real.name === entry.name && (!version || real.version === entry.version);
    return isSame || real.version === UNKNOWN ? [real] : [real, { name: entry.name, version: entry.version || UNKNOWN }];
}

// If we can't read a name and version from the link, the version is unknown: the package
// then counts as not checked, and isn't looked up under a name that may be wrong.
function fromLink(resolved, name, entry) {
    if (typeof resolved !== 'string') return { name, version: UNKNOWN };
    let url;
    try {
        url = new URL(resolved);
    } catch {
        return { name, version: EXACT.test(resolved) ? resolved : UNKNOWN };   // npm installs name@resolved
    }
    if (url.protocol === 'npm:') {
        const real = unalias(name, url.href);
        return EXACT.test(real.version) ? real : { name: real.name, version: UNKNOWN };
    }
    const tarball = fromTarball(url);
    if (tarball) return tarball;
    const isRegistry = /^registry\.(npmjs\.org|yarnpkg\.com)\.?$/.test(url.hostname);
    return isRegistry || entry.name !== name ? { name: entry.name, version: UNKNOWN } : entry;
}

// ".../@scope/name/-/name-1.2.3.tgz", as registries lay them out. URL has already
// resolved "..", tabs and backslashes, as it does for npm.
function fromTarball(url) {
    let file;
    try {
        file = decodeURIComponent(url.pathname).replace(/[\\/]+/g, '/');
    } catch {
        return null;
    }
    const m = /\/((?:@[^/]+\/)?([^/@]+))\/-\/(?:@[^/]+\/)?([^/]+)\.tgz$/.exec(file);
    if (!m || !m[3].startsWith(`${m[2]}-`) || /\/\.\.?\//.test(file)) return null;
    const version = m[3].slice(m[2].length + 1);
    return /^\d/.test(version) ? { name: m[1], version } : null;
}

function normLicense(raw) {
    if (!raw) return [];
    if (typeof raw === 'string') return [raw];
    if (Array.isArray(raw)) return raw.map((l) => (typeof l === 'string' ? l : l.type)).filter(Boolean);
    if (typeof raw === 'object' && raw.type) return [raw.type];
    return [];
}

module.exports = { parsePackageLock, parseYarnLock, installed, PACKAGE_NAME };
