'use strict';

const fs   = require('fs');
const path = require('path');
const { XMLParser, XMLValidator } = require('fast-xml-parser');
const { spawnSync }     = require('child_process');
const { createComponent, unreadPart, UNKNOWN } = require('../component');

// Values stay text: read as a number, version 2.10 is 2.1.
const PARSER = new XMLParser({ ignoreAttributes: false, parseTagValue: false, isArray: (name) => name === 'dependency' || name === 'profile' });

/**
 * Parse a Maven pom.xml.
 *
 * Strategy:
 *  1. Always parse pom.xml for declared (direct) dependencies.
 *  2. Only when opts.resolveMaven is true, run `mvn dependency:list` for the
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
        const mvnResult = tryMvnDependencyList(path.dirname(filePath));
        if (mvnResult) return mergeMvnOutput(mvnResult, directDeps);
        if (directDeps.length > 0) {
            process.stderr.write(
                `[sbomix] maven: mvn not found or failed, returning ${directDeps.length} ` +
                `declared deps only.\n`
            );
        }
        return directDeps;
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
        props[k] = String(v);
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
                version:   `${groupId}${artifactId}${version}`.includes('${') ? UNKNOWN : version,
                ecosystem: 'maven',
                hashes:    [],
                license:   null,
                scope:     isDev ? 'dev' : 'required',
            }));
        }
    }

    return components;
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

// ── Optional: mvn dependency:list ────────────────────────────────────────

function tryMvnDependencyList(projectDir) {
    // Locate mvn on PATH (works on Windows + Unix)
    const mvnCmd = process.platform === 'win32' ? 'mvn.cmd' : 'mvn';

    const result = spawnSync(
        mvnCmd,
        ['-q', '-B', 'dependency:list', '-DoutputAbsoluteArtifactFilename=false',
         '-DincludeScope=runtime', '-f', 'pom.xml'],
        { cwd: projectDir, encoding: 'utf8', timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'] }
    );

    if (result.status !== 0 || result.error) return null;
    return result.stdout;
}

/**
 * Parse `mvn dependency:list` output and merge with known direct deps. Maven knows the
 * versions that are not in pom.xml.
 *
 * Line format:
 *   [INFO]    groupId:artifactId:type:version:scope
 */
function mergeMvnOutput(stdout, directDeps) {
    const directByPurl = new Map(directDeps.map(c => [c.purl, c]));
    const components  = [];
    const resolved    = new Set();

    const pattern = /^\[INFO\]\s+([^:]+):([^:]+):[^:]+:([^:]+):(\w+)\s*$/;

    for (const line of stdout.split('\n')) {
        const m = line.match(pattern);
        if (!m) continue;

        const [, groupId, artifactId, version, scope] = m;
        const isdev = scope === 'test' || scope === 'provided';
        const comp  = createComponent({
            name:      `${groupId}/${artifactId}`,
            version,
            ecosystem: 'maven',
            hashes:    [],
            license:   null,
            scope:     isdev ? 'dev' : 'required',
        });

        resolved.add(comp.name);
        const direct = directByPurl.get(comp.purl);
        if (direct) direct.scope = comp.scope;   // Maven knows which profiles are on
        else components.push(comp);
    }

    return [...directDeps.filter((c) => c.version !== UNKNOWN || !resolved.has(c.name)), ...components];
}

module.exports = { parsePomXml };
