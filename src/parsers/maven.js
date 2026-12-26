'use strict';

const fs   = require('fs');
const os   = require('os');
const path = require('path');
const { XMLParser, XMLValidator } = require('fast-xml-parser');
const { spawnSync }     = require('child_process');
const { createComponent, unreadPart, UNKNOWN } = require('../component');

// Values stay text: read as a number, version 2.10 is 2.1.
const PARSER = new XMLParser({ ignoreAttributes: false, parseTagValue: false, htmlEntities: true, isArray: (name) => name === 'dependency' || name === 'profile' });

/**
 * Parse a Maven pom.xml.
 *
 * Strategy:
 *  1. Always parse pom.xml for declared (direct) dependencies.
 *  2. Only when opts.resolveMaven is true, run `mvn dependency:tree` for the
 *     full transitive graph. Maven executes code from the project it runs in
 *     (.mvn/jvm.config, extensions, plugins), so this must never happen on a
 *     scan by default: the project may be an untrusted clone.
 *
 * @param {string} filePath
 * @param {{ resolveMaven?: boolean }} [opts]
 */
function parsePomXml(filePath, opts = {}) {
    const xml  = fs.readFileSync(filePath, 'utf8');
    const doc  = PARSER.parse(xml);
    if (!doc.project) throw new Error('not a pom.xml');
    const proj = doc.project;

    const directDeps = parseDeclaredDeps(proj);
    // Broken XML, such as a merge conflict, is read as far as possible.
    if (XMLValidator.validate(xml) !== true) directDeps.push(unreadPart('maven'));

    if (opts.resolveMaven === true) {
        const { tree, problem } = runMvnDependencyTree(path.dirname(filePath));
        if (problem) {
            process.stderr.write(`[sbomix] maven: ${filePath}: ${problem}. Only its declared dependencies are listed.\n`);
            return [...directDeps, unreadPart('maven')];
        }
        if (hasTreeFilter(proj)) directDeps.push(unreadPart('maven'));
        return mergeMvnTree(tree, directDeps);
    }

    if (directDeps.length > 0) {
        process.stderr.write(
            `[sbomix] maven: returning ${directDeps.length} declared deps. Pass ` +
            `--resolve-maven for the full transitive graph (runs Maven inside the ` +
            `project, so only use it on code you trust).\n`
        );
    }

    return directDeps;
}

// ── Property resolution ────────────────────────────────────────────────────

function buildProperties(proj) {
    const props = Object.create(null);

    // Parent version as fallback
    if (proj.parent?.version) props['project.parent.version'] = proj.parent.version;
    // A module takes these from its parent if it has none of its own.
    const version = proj.version || proj.parent?.version;
    const groupId = proj.groupId || proj.parent?.groupId;
    if (version)              props['project.version']        = version;
    if (groupId)              props['project.groupId']        = groupId;

    addProperties(props, proj);
    return props;
}

// <properties> block of the project or of a profile
function addProperties(props, part) {
    for (const [k, v] of Object.entries(part.properties || {})) {
        const last = Array.isArray(v) ? v[v.length - 1] : v;   // set twice, the last one counts
        props[k] = typeof last === 'object' ? last['#text'] : last;
    }
}

// No name or version is longer. In a crafted file, long ones could multiply without end.
const MAX_LENGTH = 250;

function resolveValue(val, props) {
    if (!val) return val;
    const text = String(val);
    if (text.length > MAX_LENGTH) return text;
    const value = text.replace(/\$\{([^}]+)\}/g, (ref, key) => (props[key]?.length <= MAX_LENGTH ? props[key] : ref));
    return value.length > MAX_LENGTH ? text : value;
}

// ── Parse <dependencies> sections ────────────────────────────────────────

const MAX_TEXT = 10_000_000;   // characters, over all the times a part is read

/**
 * The dependencies of the project and of its build profiles. Which profiles are on depends
 * on the build, and they can change the version of any dependency. So the file is read as
 * Maven would with the profiles that are on by default, then without them, then with each one
 * alone. Maven turns the default ones off when another is on. What only those later builds
 * have is "optional".
 */
function parseDeclaredDeps(proj) {
    const profiles  = (proj.profiles?.profile || []).filter((p) => p.dependencies || p.dependencyManagement || p.properties);
    const isDefault = (profile) => profile.activation?.activeByDefault === 'true';
    const defaults  = profiles.filter(isDefault);

    const scopes = ['dev', 'optional', 'required'];
    const byPurl = new Map();   // one package can be in several parts
    const add = (comp) => {
        const known = byPurl.get(comp.purl);
        if (!known) byPurl.set(comp.purl, comp);
        else if (scopes.indexOf(comp.scope) > scopes.indexOf(known.scope)) known.scope = comp.scope;
    };

    readParts([proj, ...defaults]).forEach(add);

    const others = profiles.filter((p) => defaults.length > 1 || !isDefault(p)).map((p) => [proj, p]);
    if (defaults.length > 0) others.unshift([proj]);
    const size = textLength(proj);
    let   text = 0;
    for (const parts of others) {
        text += size + (parts[1] ? textLength(parts[1]) : 0);
        if (text > MAX_TEXT) {
            add(unreadPart('maven'));
            break;
        }
        for (const comp of readParts(parts)) add(comp.scope === 'required' ? { ...comp, scope: 'optional' } : comp);
    }
    return [...byPurl.values()];
}

function textLength({ properties, dependencies, dependencyManagement }) {
    return JSON.stringify([properties, dependencies, dependencyManagement]).length;
}

// The dependencies of all parts, with the properties and versions of all. Later parts go first.
function readParts(parts) {
    const props = buildProperties(parts[0]);
    for (const part of parts.slice(1)) addProperties(props, part);
    const mgmt = new Map();
    for (const part of parts) addDependencyMgmt(mgmt, part, props);
    return parts.flatMap((part) => parseDependencies(part, props, mgmt));
}

function parseDependencies(part, props, mgmt) {
    const raw = part.dependencies?.dependency || [];
    const components = [];

    for (const dep of raw) {
        const groupId    = resolveValue(dep.groupId,    props);
        const artifactId = resolveValue(dep.artifactId, props);
        const own        = resolveValue(dep.version,    props);
        const scope      = (dep.scope || 'compile').toLowerCase();

        // Skip import-scope BOMs (they're not real runtime deps)
        if (scope === 'import') continue;

        if (!groupId || !artifactId) {
            components.push(unreadPart('maven'));
            continue;
        }

        const isDev = scope === 'test' || scope === 'provided';

        // Without a version of its own it has the one from dependencyManagement. If that isn't
        // in this file, a parent POM or an imported BOM sets it.
        for (const version of own ? [own] : mgmt.get(managementKey(dep, props)) || [UNKNOWN]) {
            components.push(createComponent({
                name:      `${groupId}/${artifactId}`,
                version:   `${groupId}${artifactId}${version}`.includes('${') ? UNKNOWN : exactVersion(version),
                ecosystem: 'maven',
                hashes:    [],
                license:   null,
                scope:     isDev ? 'dev' : 'required',
            }));
        }
    }

    return components;
}

// "[1.2]" is 1.2 and nothing else. With a range, Maven looks for the newest version in it.
function exactVersion(version) {
    const exact = version.replace(/^\[([^,[\]()]+)\]$/, '$1').trim();
    return /[,[\]()]|^(?:LATEST|RELEASE)$/.test(exact) ? UNKNOWN : exact;
}

function addDependencyMgmt(mgmt, part, props) {
    const own = new Map();
    for (const dep of part.dependencyManagement?.dependencies?.dependency || []) {
        const key     = managementKey(dep, props);
        const version = resolveValue(dep.version, props);
        // Of several entries Maven uses the first, or the last if a parent POM or a profile
        // has managed versions too.
        if (version) own.set(key, own.has(key) ? [own.get(key)[0], version] : [version]);
    }
    for (const [key, versions] of own) mgmt.set(key, versions);
}

// Maven keeps a version for each type and classifier: a test-jar can have another than the jar.
function managementKey(dep, props) {
    return [dep.groupId, dep.artifactId, dep.type || 'jar', dep.classifier || '']
        .map((value) => resolveValue(value, props)).join(':');
}

// ── Optional: mvn dependency:tree ────────────────────────────────────────

const MVN_TIMEOUT_MS = 600_000;   // the first run downloads every dependency

/**
 * The output of `mvn dependency:tree` for one pom.xml. Its modules have their own pom.xml,
 * so they are left out (-N): Maven would write the tree of each one over the last.
 *
 * A package that can't be found has no dependencies in the tree, and nothing says so.
 * dependency:list, which runs first, fails then. Its own list is written over, because the
 * settings a project has for copying dependencies (excludeTransitive and others) shorten it.
 *
 * @returns {{ tree?: string, problem?: string }}
 */
function runMvnDependencyTree(projectDir) {
    const tmp  = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-mvn-'));
    const file = path.join(tmp, 'tree.txt');
    const args = ['-q', '-B', '-N', '-f', 'pom.xml', 'dependency:list', 'dependency:tree', `-DoutputFile=${file}`];
    const opts = { cwd: projectDir, timeout: MVN_TIMEOUT_MS, stdio: 'ignore' };
    try {
        const { status, error } = process.platform === 'win32' ? spawnMvnCmd(args, opts) : spawnSync('mvn', args, opts);
        if (error?.code === 'ENOENT')    return { problem: 'mvn was not found' };
        if (error?.code === 'ETIMEDOUT') return { problem: `mvn took longer than ${MVN_TIMEOUT_MS / 60_000} minutes` };
        if (error || status !== 0) {
            return { problem: 'mvn failed. Run "mvn dependency:list" there to see why. If it needs another module of the project, run "mvn install" first' };
        }
        // The project's own settings can skip the tree, write it elsewhere or in another format.
        // As text, it starts with the project itself. With appendOutput, the list is above it.
        const tree = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
        const start = tree.search(/^([^\s:]+:){3}[^\s:]+[^\S\n]*$/m);
        return start < 0 ? { problem: 'mvn gave no dependency tree' } : { tree: tree.slice(start) };
    } finally {
        // On Windows, a Maven that ran out of time can still have the file open.
        try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* it's in the temp folder */ }
    }
}

// Windows runs a .cmd file only through a shell, which would take one from the project first.
function spawnMvnCmd(args, opts) {
    const mvn = (process.env.PATH || '').replaceAll('"', '').split(path.delimiter).filter(path.isAbsolute)
        .map((dir) => path.join(dir, 'mvn.cmd')).find((file) => fs.existsSync(file));
    if (!mvn) return { error: { code: 'ENOENT' } };
    return spawnSync([mvn, ...args].map((arg) => `"${arg}"`).join(' '), { ...opts, shell: true });
}

// Whether the project has settings that leave packages out of the tree.
// shortcut: a parent POM outside the project and .mvn/maven.config aren't looked at, read the effective POM if one does this
function hasTreeFilter(proj) {
    const isSet = (settings) => ['scope', 'includes', 'excludes'].some((name) => Object.hasOwn(Object(settings), name));   // an empty element is ''
    return [proj, ...(proj.profiles?.profile || [])].some((part) => {
        const plugins = [part.build?.plugins?.plugin, part.build?.pluginManagement?.plugins?.plugin].flat();
        return isSet(part.properties) || plugins.some((plugin) => plugin?.artifactId === 'maven-dependency-plugin'
            && [plugin, ...[plugin.executions?.execution].flat().filter((e) => e?.id === 'default-cli')].some((p) => isSet(p.configuration)));
    });
}

/**
 * Merge the tree with the declared dependencies. Maven knows the versions that are not in
 * pom.xml, and which profiles are on.
 *
 * Line format, with the parts in brackets only on some lines:
 *   |  +- groupId:artifactId:type[:classifier]:version:scope[ (optional)]
 */
function mergeMvnTree(tree, directDeps) {
    const directByPurl = new Map(directDeps.map((c) => [c.purl, c]));
    const listed   = new Map();
    const resolved = new Set();

    const pattern = /^[^\w(]+(\w[^\s:]*):([^\s:]+):[^\s:]+(?::[^\s:]+)?:([^\s:]+):(compile|runtime|provided|test|system)\b/;

    for (const line of tree.trimEnd().split('\n').slice(1)) {
        const m = line.match(pattern);
        const [, groupId, artifactId, version, scope] = m || [];
        const comp = m ? createComponent({
            name:      `${groupId}/${artifactId}`,
            version,
            ecosystem: 'maven',
            hashes:    [],
            license:   null,
            scope:     scope === 'test' || scope === 'provided' ? 'dev' : 'required',
        }) : unreadPart('maven');

        // A package is listed once for each type and classifier.
        if (listed.get(comp.purl)?.scope !== 'required') listed.set(comp.purl, comp);
        if (!directByPurl.has(comp.purl)) resolved.add(comp.name);
    }

    const declared = directDeps.filter((c) => c.version !== UNKNOWN || !resolved.has(c.name));
    for (const comp of declared) comp.scope = listed.get(comp.purl)?.scope || comp.scope;
    return [...declared, ...[...listed.values()].filter((c) => !directByPurl.has(c.purl))];
}

module.exports = { parsePomXml };
