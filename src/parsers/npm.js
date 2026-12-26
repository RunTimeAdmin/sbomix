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
const { posix } = require('path');
const yaml = require('yaml');
const { createComponent, makePurl, LOGIN, UNKNOWN, EXACT } = require('../component');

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
    const byPath  = new Map();
    const folders = new Map([['', newFolder()]]);   // "node_modules/a/" -> what linkPackages needs
    const others  = [];
    const links   = [];
    const folderAt = (dir) => folders.get(dir) || folders.set(dir, newFolder()).get(dir);
    const install  = (path, comp) => {
        const at = path.lastIndexOf('node_modules/');
        if (at === 0 || path[at - 1] === '/') folderAt(path.slice(0, at)).packages.push([path.slice(at + 'node_modules/'.length), comp]);
    };

    for (const [path, entry] of Object.entries(packages)) {
        if (path === '') continue;
        const pkg = entry && typeof entry === 'object' ? entry : {};   // a text has a `link` function of its own
        if (pkg.link && !pkg.version && typeof pkg.resolved === 'string') {   // to a package of the project's own
            links.push([path, pkg.resolved]);
            continue;
        }
        // Extract canonical name: last segment after "node_modules/"
        const parts = path.split('node_modules/').filter(Boolean);
        const folder = parts[parts.length - 1].replace(/\/$/, '');
        const isInstalled = /node_modules[\\/]/.test(path);   // and not one of the project's own. npm on Windows takes a "\" too
        const isOwn = !isInstalled && !pkg.resolved;
        // An installed package has its own `name` here when it is an alias.
        const alias = isInstalled && pkg.name && pkg.name !== folder ? pkg.name : undefined;
        const isOdd = isInstalled && ![folder, alias ?? folder].every((n) => typeof n === 'string' && PACKAGE_NAME.test(n));
        const [{ name, version }, other] = installed({
            name: isOwn ? ownName(path, pkg.name) : folder,
            alias: isOdd ? undefined : alias,
            version: isOdd ? UNKNOWN : pkg.version,
            resolved: pkg.resolved,
        });
        if (!version && !isInstalled && !isOwn) continue;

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
            localPath: isOwn ? path : undefined,
        });
        byPath.set(path, comp);
        // npm installs the devDependencies of the project's own packages only.
        const requires = { ...pkg.dependencies, ...pkg.optionalDependencies, ...(isOwn && pkg.devDependencies) };
        Object.assign(folderAt(`${path}/`), { comp, requires });
        install(path, comp);
    }
    // One that leads to nothing listed still hides the package of that name further up.
    for (const [path, target] of links) install(path, byPath.get(target) || null);

    // Sorted, a folder comes right before everything inside it.
    const above = [];
    for (const dir of [...folders.keys()].sort()) {
        while (above.length && !dir.startsWith(above.at(-1))) above.pop();
        if (above.length) folders.get(above.at(-1)).inside.push(folders.get(dir));
        above.push(dir);
    }
    linkPackages(folders.get(''));

    return [...byPath.values(), ...others];
}

// npm leaves the name out when the folder has the same.
function ownName(path, name) {
    if (typeof name === 'string' && PACKAGE_NAME.test(name)) return name;
    if (path.includes('//')) return UNKNOWN;   // a link, with a token perhaps
    const scope = posix.basename(posix.dirname(path));
    return (scope.startsWith('@') ? `${scope}/` : '') + posix.basename(path);
}

// `packages` are the [name, component] pairs in its node_modules, `inside` the folders below it.
function newFolder() {
    return { packages: [], inside: [], comp: null, requires: {} };
}

/**
 * Link each package to what it requires the way Node finds it: in the nearest node_modules
 * folder going up from its own. `nearest` has name -> [component, the one it hides].
 */
function linkPackages(root) {
    const nearest = new Map();
    const todo    = [root];
    while (todo.length) {
        const folder = todo.at(-1);
        if (folder.isOpen) {   // everything inside is done
            for (const [name] of folder.packages) nearest.set(name, nearest.get(name)[1]);
            todo.pop();
            continue;
        }
        folder.isOpen = true;
        for (const [name, dep] of folder.packages) nearest.set(name, [dep, nearest.get(name)]);
        for (const name of Object.keys(folder.requires)) {
            const dep = nearest.get(name)?.[0];
            if (dep) folder.comp.dependsOn.push(dep.purl);
        }
        for (const inner of folder.inside) todo.push(inner);
    }
}

// v1: nested dependencies tree
function parseV1(data) {
    const results = [];
    const root    = newFolder();
    walkV1(data.dependencies || {}, results, root);
    linkPackages(root);
    return results;
}

function walkV1(deps, out, folder) {
    for (const [name, pkg] of Object.entries(deps)) {
        const [real, other] = installed({ name, version: pkg.version, resolved: pkg.resolved });
        const own = newFolder();
        if (pkg.dependencies) walkV1(pkg.dependencies, out, own);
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
        folder.packages.push([name, comp]);
        folder.inside.push(Object.assign(own, { comp, requires: pkg.requires || {} }));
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

// ".../name-1.2.3.tgz", also from a mirror with links of its own
function isTarballOf(name, link) {
    const file = URL.parse(link)?.pathname.split('/').pop() ?? '';
    return file.startsWith(`${name}-`) && /^\d+\.\d+\.\d+.*\.tgz$/.test(file.slice(name.length + 1));
}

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
            const request = pattern.replace(/^@?[^@]+@npm:(?=@?[^@]+@)/, '');
            const [, start, range] = /^(@?[^@]*)@?(?:npm:)?(.*)$/s.exec(request);
            // "token@host.example/x" looks like name@range: only a name that `resolved` has counts.
            const name = LOGIN.test(request) && !isTarballOf(start, resolved) ? '' : start;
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
