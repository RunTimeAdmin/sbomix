'use strict';

/**
 * SPDX 2.3 JSON generator.
 * Spec: https://spdx.github.io/spdx-spec/v2.3/
 *
 * SPDX uses a different identity model from CycloneDX:
 *   - Every element has an SPDXID (SPDXRef-<id>)
 *   - Relationships are expressed as triples: (A, RELATIONSHIP_TYPE, B)
 *   - The document itself is a package (SPDXRef-DOCUMENT)
 */

const crypto = require('crypto');
const { hexHashes } = require('../component');

const SPDX_VERSION = 'SPDX-2.3';

/**
 * Generate an SPDX 2.3 document.
 * @param {object[]} components
 * @param {object} meta
 * @param {string} meta.name
 * @param {string} meta.version
 * @param {string} [meta.author]
 * @returns {object} parsed JSON
 */
function generateSPDX(components, meta = {}) {
    const deduped = deduplicateComponents(components);
    const now = new Date().toISOString();
    const docName = `${meta.name || 'unknown'}-${meta.version || '0.0.0'}`;
    const namespace = `https://sbomix.com/sbom/${docName}-${shortHash()}`;

    // Compute SPDX IDs once — reused by packages and relationships
    const spdxIds = buildSpdxIds(deduped);

    const packages = deduped.map((comp) => spdxPackage(comp, spdxIds.get(comp.purl)));
    const relationships = buildRelationships(deduped, spdxIds);

    return {
        spdxVersion: SPDX_VERSION,
        dataLicense: 'CC0-1.0',
        SPDXID: 'SPDXRef-DOCUMENT',
        name: docName,
        documentNamespace: namespace,
        creationInfo: {
            created: now,
            creators: [
                `Tool: sbomix-${require('../../package.json').version}`,
                ...(meta.author ? [`Organization: ${meta.author}`] : []),
            ],
            licenseListVersion: '3.22',
        },
        packages,
        relationships,
    };
}

function spdxPackage(comp, spdxId) {
    const pkg = {
        SPDXID: spdxId,
        name: comp.name,
        versionInfo: comp.version,
        downloadLocation: comp.homepage || 'NOASSERTION',
        filesAnalyzed: false,
        externalRefs: [{
            referenceCategory: 'PACKAGE-MANAGER',
            referenceType: 'purl',
            referenceLocator: comp.purl,
        }],
    };

    if (comp.description) pkg.comment = comp.description;

    if (comp.licenses && comp.licenses.length > 0) {
        pkg.licenseConcluded = comp.licenses.join(' AND ');
        pkg.licenseDeclared = comp.licenses.join(' AND ');
    } else {
        pkg.licenseConcluded = 'NOASSERTION';
        pkg.licenseDeclared = 'NOASSERTION';
    }

    pkg.copyrightText = 'NOASSERTION';

    const hashes = hexHashes(comp.hashes);
    if (hashes.length > 0) {
        pkg.checksums = hashes.map((h) => ({
            algorithm: h.alg.replace('-', ''),  // SHA-256 -> SHA256
            checksumValue: h.content,
        }));
    }

    return pkg;
}

function buildRelationships(components, spdxIds) {
    const rels = [];

    for (const comp of components) {
        if (['required', 'optional', 'dev'].includes(comp.scope)) {
            rels.push({
                spdxElementId: 'SPDXRef-DOCUMENT',
                relationshipType: 'DESCRIBES',
                relatedSpdxElement: spdxIds.get(comp.purl),
            });
        }
    }

    for (const comp of components) {
        for (const depPurl of (comp.dependsOn || [])) {
            const depId = spdxIds.get(depPurl);
            if (depId) {
                rels.push({
                    spdxElementId: spdxIds.get(comp.purl),
                    relationshipType: 'DEPENDS_ON',
                    relatedSpdxElement: depId,
                });
            }
        }
    }

    return rels;
}

// "string_decoder" and "string-decoder" are the same once sanitized. The second gets a hash
// of its purl at the end.
function buildSpdxIds(components) {
    const ids  = new Map();
    const used = new Set();
    for (const { purl } of components) {
        let id = `SPDXRef-${sanitizeSpdxId(purl)}`;
        while (used.has(id)) id += `-${crypto.createHash('sha256').update(purl).digest('hex').slice(0, 12)}`;
        used.add(id);
        ids.set(purl, id);
    }
    return ids;
}

function sanitizeSpdxId(purl) {
    // SPDX IDs: only letters, numbers, '.', '-'
    return purl.replace(/[^a-zA-Z0-9.\-]/g, '-').replace(/-+/g, '-').slice(0, 128);
}

function deduplicateComponents(components) {
    const seen = new Map();
    for (const comp of components) {
        if (!seen.has(comp.purl)) seen.set(comp.purl, comp);
    }
    return Array.from(seen.values());
}

function shortHash() {
    return crypto.randomBytes(4).toString('hex');
}

module.exports = { generateSPDX };
