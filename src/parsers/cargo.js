'use strict';

/**
 * Cargo.lock parser (Rust).
 * Cargo.lock is a complete, authoritative dependency graph — every transitive
 * dep is listed with its exact version and checksum. No inference needed.
 *
 * Supports both Cargo.lock v3 (checksum per-package) and v4 (same structure).
 */

const fs = require('fs');
const { parse: parseToml } = require('smol-toml');
const { createComponent, makePurl } = require('../component');

function parseCargoLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = parseToml(raw);
    const packages = data.package || [];

    // Build "name" and "name version" -> purl map for dependency resolution
    const index = new Map();
    for (const pkg of packages) {
        const purl = makePurl('cargo', pkg.name, pkg.version);
        index.set(pkg.name, purl);
        index.set(`${pkg.name} ${pkg.version}`, purl);
    }

    return packages.map((pkg) => {
        const hashes = [];
        if (pkg.checksum) {
            // Cargo.lock checksum is a hex SHA-256
            hashes.push({ alg: 'SHA-256', content: pkg.checksum });
        }

        // dependencies: "name" when there is one version of it, "name version" or
        // "name version (registry)" when there are more
        const dependsOn = (pkg.dependencies || [])
            .map((dep) => index.get(dep.split(/\s+/).slice(0, 2).join(' ')))
            .filter(Boolean);

        return createComponent({
            name: pkg.name,
            version: pkg.version,
            ecosystem: 'cargo',
            hashes,
            dependsOn,
        });
    });
}

module.exports = { parseCargoLock };
