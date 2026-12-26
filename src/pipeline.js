'use strict';

/**
 * Main SBOM generation pipeline.
 *
 * Input:  a local directory (or GitHub owner/repo@tag)
 * Output: { cyclonedx: object, spdx: object, components: [], stats: {} }
 */

const fs = require('fs');
const path = require('path');
const { UNKNOWN, isLocal, hexHashes } = require('./component');
const { detect, detectDockerfiles } = require('./parsers/detect');
const { parseLockFile } = require('./parsers/index');
const { parseDockerfile } = require('./parsers/dockerfile');
const { fetchBaseImageVulns } = require('./basevuln');
const { enrichWithOSV } = require('./osv');
const { enrichWithLicenses } = require('./licenses');
const { generateCycloneDX, validateCycloneDX } = require('./generators/cyclonedx');
const { generateSPDX } = require('./generators/spdx');
const { assessLicenses } = require('./licensePolicy');
const { detectAILocal, enrichAIComponents, finalizeAIResult } = require('./aibom');
const { buildAIBomDocument, attachToCycloneDX } = require('./ai/document');

// These files don't name the packages that the listed ones bring along.
const DIRECT_ONLY = new Set(['requirements', 'maven-pom']);

/**
 * Generate SBOMs from a local directory.
 *
 * @param {string} dir         - local path containing lock files
 * @param {object} opts
 * @param {string} [opts.name]     - project name (default: basename of dir)
 * @param {string} [opts.version] - version / tag
 * @param {string} [opts.author]  - org or author name
 * @param {boolean} [opts.vulns]     - run OSV vulnerability enrichment (default: true)
 * @param {boolean} [opts.licenses]  - run deps.dev license enrichment (default: true)
 * @param {boolean} [opts.recursive] - walk subdirs for monorepos (default: true)
 * @param {string}  [opts.format]    - 'both' | 'cyclonedx' | 'spdx' (default: 'both')
 * @param {boolean} [opts.docker]    - audit Dockerfiles and include base images (default: true)
 * @param {boolean} [opts.resolveMaven] - run `mvn dependency:tree` in Maven projects (default: false).
 *                                        Executes Maven inside the scanned project: trusted code only.
 * @param {boolean} [opts.aibom]     - detect AI/ML components and assess threats (default: true)
 * @param {boolean} [opts.aibomEnrich] - run HuggingFace Hub enrichment for AI components
 *                                        (network). Defaults to opts.vulns — off on fast scans.
 * @param {boolean} [opts.promptSnippets] - copy the first 400 chars of each prompt file into the AI BOM (default: false)
 * @param {object}  [opts.signingKeys] - { classicalPrivateKey, classicalPublicKey, pqcPrivateKey?, pqcPublicKey? }
 *                                        when present, the AI BOM lineage is cryptographically signed
 */
async function generateFromDirectory(dir, opts = {}) {
    const startMs = Date.now();
    const name = opts.name || path.basename(dir);
    const version = opts.version || 'unknown';
    const runVulns    = opts.vulns    !== false;
    const runLicenses = opts.licenses !== false;
    const runDocker   = opts.docker   !== false;
    const runAIBOM    = opts.aibom    !== false;
    // AI Hub enrichment is network-bound — defaults to follow vulns (off on the
    // server fast-scan path), so local detection alone keeps the hot path fast.
    const runAIEnrich = opts.aibomEnrich !== undefined ? opts.aibomEnrich : runVulns;
    const fmt = opts.format || 'both';
    const wantCDX  = fmt !== 'spdx';
    const wantSPDX = fmt !== 'cyclonedx';

    // 1. Detect lock files
    const lockFiles = detect(dir, { recursive: opts.recursive !== false });
    if (lockFiles.length === 0) {
        // Name what the user actually pointed at (e.g. "expressjs/express"),
        // not the internal temp clone directory.
        throw new Error(`No supported lock files found in ${opts.sourceLabel || dir}.\n`
            + 'Expected one of: package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, Pipfile.lock, requirements.txt, Cargo.lock, go.mod, pom.xml, gradle.lockfile, packages.lock.json, Gemfile.lock, composer.lock, Package.resolved, pubspec.lock');
    }

    // 2. Parse all lock files
    const parsed = [];
    const ecosystemsFound = new Set();
    const withTree = new Set();   // the pom.xml files that Maven gave everything for
    let skippedFiles = 0;
    for (const lf of lockFiles) {
        // One malformed lock file (a broken test fixture, a vendored sample, an
        // unsupported variant) must never abort the whole scan — skip it with a
        // warning and keep going. Real repos are full of such files.
        try {
            const comps = parseLockFile(lf, { resolveMaven: opts.resolveMaven === true });
            parsed.push(...comps);
            ecosystemsFound.add(lf.ecosystem);
            // Without Maven's tree, or with one that isn't whole, there is a package named "unknown".
            if (lf.type === 'maven-pom' && opts.resolveMaven === true && !comps.some((c) => c.name === UNKNOWN)) withTree.add(lf);
        } catch (err) {
            skippedFiles++;
            // A parser's message can quote the file, and so a token in it. Only the size cap's
            // (a RangeError) and the file system's are shown.
            const line   = /\bline:? (\d+)/i.exec(err.message);
            const reason = err instanceof RangeError || err.syscall ? err.message : `could not be parsed${line ? ` (line ${line[1]})` : ''}`;
            console.warn(`[sbomix] Skipped ${lf.path} (${lf.type}): ${reason}`);
        }
    }

    const allComponents = mergeComponents(parsed);

    // 2b. AI BOM — LOCAL detection only (filesystem, no network). Fast hot path.
    //     Hub enrichment is deferred to the parallel block below, mirroring OSV.
    let aiLocal = null;
    let aiBOM   = { components: [], threats: [], stats: {} };
    if (runAIBOM) {
        try {
            const pypiComps = allComponents.filter((c) => c.ecosystem === 'pypi');
            // Weight hashing is local but I/O-heavy on large models — follow the
            // same gate as enrichment so the server fast scan stays fast.
            aiLocal = detectAILocal(dir, pypiComps, { hashWeights: runAIEnrich, promptSnippets: opts.promptSnippets === true });
            allComponents.push(...aiLocal.components);
        } catch (e) {
            console.warn(`[sbomix] AI BOM warning: ${e.message}`);
        }
    }

    // 2c. Dockerfile audit — runs independently of lock-file count
    const dockerfileAudit = [];
    if (runDocker) {
        const maxDepth = opts.recursive !== false ? 4 : 0;
        for (const df of detectDockerfiles(dir, { maxDepth })) {
            try {
                dockerfileAudit.push(parseDockerfile(df.path));
            } catch (e) {
                console.warn(`[sbomix] Dockerfile parse warning (${df.path}): ${e.message}`);
            }
        }
    }

    // 3. Parallel enrichment — all network lookups fire concurrently:
    //    library OSV + licenses, container base-image CVEs, and AI Hub metadata.
    //    AI library components skip OSV/license (they're models, not packages), and so do
    //    the project's own packages.
    const libCompsForEnrich = allComponents.filter((c) => c.ecosystem !== 'ai' && c.ecosystem !== 'container' && !isLocal(c));
    const baseVulnMap = new Map();
    const [, osv, baseImagesChecked, aiEnrich] = await Promise.all([
        runLicenses && libCompsForEnrich.length > 0 ? enrichWithLicenses(libCompsForEnrich) : null,
        runVulns    && libCompsForEnrich.length > 0 ? enrichWithOSV(libCompsForEnrich)      : null,
        runDocker   ? fetchAllBaseVulns(dockerfileAudit, baseVulnMap)                        : null,
        (runAIBOM && runAIEnrich && aiLocal) ? enrichAIComponents(aiLocal.enrichTargets) : null,
    ]);

    // 3a. Merge enrichment results (threats + Hub-discovered dataset components)
    //     into the local result, then finalize. Threats from enrichment
    //     (NO_PROVENANCE, RESTRICTED_LICENSE) must not be dropped.
    if (aiLocal) {
        if (aiEnrich?.threats?.length)    aiLocal.threats.push(...aiEnrich.threats);
        if (aiEnrich?.components?.length) {
            aiLocal.components.push(...aiEnrich.components);
            allComponents.push(...aiEnrich.components);
        }
        aiBOM = finalizeAIResult(aiLocal);
    }

    // 3b. Add container base images after enrichment — keeps them out of OSV/license
    //     lookups and the quality score calculation.
    //     One per image, however many build stages or Dockerfiles use it.
    const seenImages = new Set();
    for (const audit of dockerfileAudit) {
        for (const img of audit.baseImages) {
            if (seenImages.has(img.raw)) continue;
            seenImages.add(img.raw);
            const comp = makeContainerComponent(img);
            comp.vulnerabilities = baseVulnMap.get(img.raw) || [];
            allComponents.push(comp);
        }
    }

    // 4. Generate only requested formats
    const incomplete = skippedFiles > 0 || lockFiles.some((lf) => DIRECT_ONLY.has(lf.type));
    const meta = { name, version, author: opts.author, incomplete };
    let cyclonedx, spdx;

    if (wantCDX) {
        cyclonedx = generateCycloneDX(allComponents, meta);
        const cdxCheck = validateCycloneDX(cyclonedx);
        if (!cdxCheck.valid) {
            throw new Error(`CycloneDX generator produced invalid output: ${cdxCheck.errors.join('; ')}`);
        }
    }
    if (wantSPDX) {
        spdx = generateSPDX(allComponents, meta);
    }

    // 4b. Assemble the AI BOM attestation: hash-chained lineage, optional PQC
    //     signature, and ISO 42001 / EU AI Act control mapping. Attach the
    //     signature + lineage reference to the CycloneDX BOM.
    let aiBomDocument = null;
    if (runAIBOM && aiBOM.components.length > 0) {
        try {
            aiBomDocument = buildAIBomDocument({
                aiComponents:   aiBOM.components,
                threats:        aiBOM.threats,
                meta,
                keys:           opts.signingKeys || null,
                agentic:        aiBOM.agentic || null,
            });
            if (cyclonedx) attachToCycloneDX(cyclonedx, aiBomDocument, opts.signingKeys);
        } catch (e) {
            console.warn(`[sbomix] AI BOM attestation warning: ${e.message}`);
        }
    }

    const elapsedMs = Date.now() - startMs;
    const libComponents = allComponents.filter((c) => c.ecosystem !== 'container' && c.ecosystem !== 'ai');
    const { vulnCount, criticalCount } = countVulns(libComponents);
    const licenseCompliance = assessLicenses(libComponents);

    const dockerFindings    = dockerfileAudit.reduce((acc, a) => acc + a.findings.length, 0);
    const dockerHigh        = dockerfileAudit.reduce((acc, a) => acc + a.summary.high, 0);
    const { vulnCount: baseVulnCount, criticalCount: baseCriticalCount } =
        countVulns(allComponents.filter((c) => c.ecosystem === 'container'));

    return {
        cyclonedx,
        spdx,
        components: allComponents,
        dockerfileAudit,
        aiThreats: aiBOM.threats,
        aiBom: aiBomDocument,
        stats: {
            totalComponents: new Set(allComponents.map((c) => c.purl)).size,   // as in the SBOM, where prompt files of the same name share an entry
            ecosystems: [...ecosystemsFound],
            lockFilesScanned: lockFiles.map((lf) => lf.path),
            dockerfilesScanned: dockerfileAudit.map((a) => a.path),
            vulnerabilities: vulnCount,
            critical: criticalCount,
            vulnDataIncomplete: (runVulns && (skippedFiles > 0 || osv?.incomplete === true)) || baseImagesChecked === false,   // some packages were not checked
            baseImageVulns: baseVulnCount,
            baseImageCritical: baseCriticalCount,
            qualityScore: computeQualityScore(allComponents, lockFiles, withTree),
            licenseCompliance,
            dockerFindings,
            dockerHigh,
            elapsedMs,
            // AI BOM stats
            aiModels:        aiBOM.stats.aiModels        ?? 0,
            aiApiProviders:  aiBOM.stats.apiProviders    ?? 0,
            aiFrameworks:    aiBOM.stats.frameworks      ?? 0,
            aiThreats:       aiBOM.stats.aiThreats       ?? 0,
            aiCritical:      aiBOM.stats.criticalThreats ?? 0,
            aiHigh:          aiBOM.stats.highThreats     ?? 0,
        },
    };
}

/**
 * Write SBOM output files to a directory.
 *
 * @param {object} result   - from generateFromDirectory
 * @param {string} outDir   - directory to write to
 * @param {object} [opts]
 * @param {string} [opts.aibomFormat] - 'json' | 'yaml' for the AI BOM (default: 'json')
 * @returns {{ cyclonedxPath, spdxPath, aibomPath }}
 */
function writeOutputs(result, outDir, opts = {}) {
    fs.mkdirSync(outDir, { recursive: true });
    const cdxPath  = path.join(outDir, 'bom.cyclonedx.json');
    const spdxPath = path.join(outDir, 'bom.spdx.json');
    if (result.cyclonedx) fs.writeFileSync(cdxPath,  JSON.stringify(result.cyclonedx, null, 2));
    if (result.spdx)      fs.writeFileSync(spdxPath, JSON.stringify(result.spdx,      null, 2));

    let aibomPath = null;
    if (result.aiBom) {
        const { serializeAIBom } = require('./ai/document');
        const fmt = (opts.aibomFormat || 'json').toLowerCase();
        const ext = (fmt === 'yaml' || fmt === 'yml') ? 'yaml' : 'json';
        aibomPath = path.join(outDir, `aibom.${ext}`);
        fs.writeFileSync(aibomPath, serializeAIBom(result.aiBom, fmt));
    }

    return {
        cyclonedxPath: result.cyclonedx ? cdxPath : null,
        spdxPath:      result.spdx ? spdxPath : null,
        aibomPath,
    };
}

const SCOPES     = ['required', 'optional', 'dev'];   // strongest first
const NOASSERT   = new Set(['NOASSERTION', 'UNKNOWN', null, undefined, '']);
const hasLicense = (comp) => comp.licenses?.length > 0 && !NOASSERT.has(comp.licenses[0]);

// One entry for each package, however many modules list it, or places in one lock file.
// What one module only tests with, another can ship.
function mergeComponents(components) {
    const merged = new Map();
    for (const comp of components) {
        if (!merged.has(comp.purl)) merged.set(comp.purl, { first: comp, dependsOn: new Set() });
        const { first, dependsOn } = merged.get(comp.purl);
        if (SCOPES.indexOf(comp.scope) < SCOPES.indexOf(first.scope)) first.scope = comp.scope;
        if (!first.hashes.length) first.hashes = comp.hashes;
        if (!hasLicense(first) && hasLicense(comp)) first.licenses = comp.licenses;
        if (!isLocal(comp)) delete first.properties;   // one is installed from the registry
        for (const purl of comp.dependsOn) dependsOn.add(purl);
    }
    return [...merged.values()].map(({ first, dependsOn }) => Object.assign(first, { dependsOn: [...dependsOn] }));
}

function countVulns(components) {
    let vulnCount = 0, criticalCount = 0;
    for (const c of components) {
        for (const v of (c.vulnerabilities || [])) {
            vulnCount++;
            if (v.severity === 'CRITICAL') criticalCount++;
        }
    }
    return { vulnCount, criticalCount };
}

// A scanned repo can hold any number of Dockerfiles, and each distinct base
// image costs up to five Docker Hub / OSV requests. Cap the lookups and run a
// few at a time, so one repo cannot flood the registry from the hosted worker.
const MAX_BASE_IMAGE_LOOKUPS = 20;
const BASE_IMAGE_CONCURRENCY = 4;

// Returns false when some packages of a base image were not checked.
async function fetchAllBaseVulns(audits, vulnMap) {
    let checked = true;
    // Deduplicate across Dockerfiles so a shared base image is only queried once
    const unique = [...new Map(
        audits.flatMap((a) => a.baseImages).map((i) => [i.raw, i])
    ).values()];
    if (unique.length > MAX_BASE_IMAGE_LOOKUPS) {
        console.warn(`[sbomix] ${unique.length} distinct base images; CVE lookup limited to the first ${MAX_BASE_IMAGE_LOOKUPS}`);
        checked = false;
    }
    const todo = unique.slice(0, MAX_BASE_IMAGE_LOOKUPS);

    for (let i = 0; i < todo.length; i += BASE_IMAGE_CONCURRENCY) {
        await Promise.all(todo.slice(i, i + BASE_IMAGE_CONCURRENCY).map(async (img) => {
            try {
                const found = await fetchBaseImageVulns(img);
                if (found?.vulns.length > 0) vulnMap.set(img.raw, found.vulns);
                if (found?.incomplete) checked = false;
            } catch {
                // best-effort: never fail the pipeline
            }
        }));
    }
    return checked;
}

function makeContainerComponent(img) {
    const tag     = img.tag || null;
    const digest  = img.digest || null;
    const version = tag || digest || 'unknown';
    // PURL spec: pkg:docker/<name>@<tag-or-digest>. A tag can move, so "node:18" and
    // "node:18@sha256:..." are two images.
    // Official Docker Hub images (no slash) are under the 'library' namespace
    const purlName = img.name.includes('/') ? img.name : `library/${img.name}`;
    const purl = `pkg:docker/${purlName}@${digest || version}`;
    return {
        type: 'container',
        name: img.name,
        version,
        ecosystem: 'container',
        baseImage: img.raw,
        purl,
        scope: 'required',
        licenses: [],
        hashes: digest ? [{ alg: 'SHA-256', content: digest.replace('sha256:', '') }] : [],
        dependsOn: [],
        description: 'Docker base image',
        homepage: '',
        vulnerabilities: [],
    };
}

/**
 * Score 0-100 measuring SBOM completeness against CISA 2025 minimum elements.
 *
 * 25 pts  — all components have a valid purl
 * 25 pts  — all components have at least one hash
 * 25 pts  — all components have a known license (not NOASSERTION)
 * 25 pts  — all lock files are high-fidelity (not requirements.txt, or pom.xml without Maven's tree)
 */
function computeQualityScore(components, lockFiles, withTree) {
    // Only score library components — container and AI components are tracked separately
    let libs = components.filter((c) => c.ecosystem !== 'container' && c.ecosystem !== 'ai');
    if (!libs.length) return 0;
    // The project's own packages have no checksum anywhere, so they only count if there is nothing else.
    if (!libs.every(isLocal)) libs = libs.filter((c) => !isLocal(c));

    let withPurl = 0, withHash = 0, withLicense = 0;

    for (const c of libs) {
        if (c.purl && !c.purl.includes('NOASSERTION')) withPurl++;
        if (hexHashes(c.hashes).length) withHash++;
        if (hasLicense(c)) withLicense++;
    }

    const weakCount = lockFiles.filter((lf) => DIRECT_ONLY.has(lf.type) && !withTree.has(lf)).length;
    const strongFraction = lockFiles.length > 0
        ? (lockFiles.length - weakCount) / lockFiles.length
        : 1;

    return Math.round(
        25 * (withPurl    / libs.length) +
        25 * (withHash    / libs.length) +
        25 * (withLicense / libs.length) +
        25 * strongFraction
    );
}

module.exports = { generateFromDirectory, writeOutputs };
