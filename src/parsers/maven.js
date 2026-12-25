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

function resolveValue(val, props) {
    if (!val) return val;
    return String(val).replace(/\$\{([^}]+)\}/g, (_, key) => props[key] ?? `\${${key}}`);
}

// ── Parse <dependencies> sections ────────────────────────────────────────

/**
 * The dependencies of the project and of its build profiles. Which profiles are on depends
 * on the build, so those that aren't by default have scope "optional".
 */
function parseDeclaredDeps(proj) {
    const profiles  = proj.profiles?.profile || [];
    const isDefault = (profile) => profile.activation?.activeByDefault === 'true';
    const parts     = [proj, ...profiles.filter(isDefault)];

    // A profile's own properties and versions go before the project's.
    const props = buildProperties(proj);
    for (const part of parts.slice(1)) addProperties(props, part);
    const mgmt = Object.create(null);
    for (const part of parts) addDependencyMgmt(mgmt, part, props);

    const components = parts.flatMap((part) => parseDependencies(part, props, mgmt));
    for (const profile of profiles) {
        if (isDefault(profile) || !profile.dependencies) continue;
        const ownProps = Object.create(props);
        const ownMgmt  = Object.create(mgmt);
        addProperties(ownProps, profile);
        addDependencyMgmt(ownMgmt, profile, ownProps);
        for (const comp of parseDependencies(profile, ownProps, ownMgmt)) {
            components.push(comp.scope === 'required' ? { ...comp, scope: 'optional' } : comp);
        }
    }

    // One package can be in several parts.
    const scopes = ['dev', 'optional', 'required'];
    const byPurl = new Map();
    for (const comp of components) {
        const known = byPurl.get(comp.purl);
        if (!known) byPurl.set(comp.purl, comp);
        else if (scopes.indexOf(comp.scope) > scopes.indexOf(known.scope)) known.scope = comp.scope;
    }
    return [...byPurl.values()];
}

function parseDependencies(part, props, mgmt) {
    const raw = part.dependencies?.dependency || [];
    const components = [];

    for (const dep of raw) {
        const groupId    = resolveValue(dep.groupId,    props);
        const artifactId = resolveValue(dep.artifactId, props);
        let   version    = resolveValue(dep.version,    props);
        const scope      = (dep.scope || 'compile').toLowerCase();

        // Skip import-scope BOMs (they're not real runtime deps)
        if (scope === 'import') continue;

        // Fall back to dependencyManagement version
        if (!version) version = resolveValue(mgmt[managementKey(dep, props)], props);

        if (!groupId || !artifactId) {
            components.push(unreadPart('maven'));
            continue;
        }
        // Set by a parent POM or an imported BOM, which aren't in this file.
        if (!version || `${groupId}${artifactId}${version}`.includes('${')) version = UNKNOWN;

        const isDev = scope === 'test' || scope === 'provided';

        components.push(createComponent({
            name:      `${groupId}/${artifactId}`,
            version,
            ecosystem: 'maven',
            hashes:    [],
            license:   null,
            scope:     isDev ? 'dev' : 'required',
        }));
    }

    return components;
}

// Versions stay as written: a profile can change the property in one.
function addDependencyMgmt(mgmt, part, props) {
    for (const dep of part.dependencyManagement?.dependencies?.dependency || []) {
        if (dep.version) mgmt[managementKey(dep, props)] = dep.version;
    }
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
    const directPurls = new Set(directDeps.map(c => c.purl));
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
        if (directPurls.has(comp.purl)) continue;

        components.push(comp);
    }

    return [...directDeps.filter((c) => c.version !== UNKNOWN || !resolved.has(c.name)), ...components];
}

module.exports = { parsePomXml };
