'use strict';

const { parsePackageLock, parseYarnLock } = require('./npm');
const { parsePoetryLock, parsePipfileLock, parseRequirementsTxt } = require('./python');
const { parseCargoLock } = require('./cargo');
const { parseGoModules } = require('./golang');
const { parsePnpmLock }  = require('./pnpm');
const { parsePomXml }        = require('./maven');
const { parseGradleLock }    = require('./gradle');
const { parsePackagesLock }  = require('./dotnet');
const { parseGemfileLock }          = require('./ruby');
const { parseComposerLock }         = require('./php');
const { parseSwiftPackageResolved } = require('./swift');
const { parsePubspecLock }          = require('./dart');
const fs   = require('fs');
const path = require('path');

// Lock files from an untrusted repo are read whole and parsed synchronously, so
// cap their size. Large real-world monorepo lock files sit well under this.
const MAX_LOCKFILE_BYTES = 20 * 1024 * 1024;

function assertUnderCap(filePath) {
    let size;
    try { size = fs.statSync(filePath).size; } catch { return; }   // missing go.sum etc.: parser decides
    if (size > MAX_LOCKFILE_BYTES) {
        throw new RangeError(`${path.basename(filePath)} is ${(size / 1048576).toFixed(1)} MB, over the ${MAX_LOCKFILE_BYTES / 1048576} MB lock file cap`);
    }
}

/**
 * Parse a single detected lock file.
 * Throws if the file (or go.sum next to go.mod) is over MAX_LOCKFILE_BYTES.
 * @param {{ type: string, path: string }} lockFile
 * @param {{ resolveMaven?: boolean }} [opts]
 * @returns {Array<object>} components
 */
function parseLockFile(lockFile, opts = {}) {
    assertUnderCap(lockFile.path);
    if (lockFile.type === 'go-modules') assertUnderCap(path.join(path.dirname(lockFile.path), 'go.sum'));
    switch (lockFile.type) {
        case 'npm-lock':    return parsePackageLock(lockFile.path);
        case 'yarn-lock':   return parseYarnLock(lockFile.path);
        case 'pnpm-lock':   return parsePnpmLock(lockFile.path);
        case 'poetry-lock': return parsePoetryLock(lockFile.path);
        case 'pipfile-lock':return parsePipfileLock(lockFile.path);
        case 'requirements':return parseRequirementsTxt(lockFile.path);
        case 'cargo-lock':  return parseCargoLock(lockFile.path);
        case 'go-modules':  return parseGoModules(path.dirname(lockFile.path));
        case 'maven-pom':   return parsePomXml(lockFile.path, { resolveMaven: opts.resolveMaven === true });
        case 'gradle-lock': return parseGradleLock(lockFile.path);
        case 'nuget-lock':    return parsePackagesLock(lockFile.path);
        case 'gemfile-lock':  return parseGemfileLock(lockFile.path);
        case 'composer-lock': return parseComposerLock(lockFile.path);
        case 'swift-lock':    return parseSwiftPackageResolved(lockFile.path);
        case 'pubspec-lock':  return parsePubspecLock(lockFile.path);
        default:
            console.warn(`[sbomix] Unknown lock file type: ${lockFile.type}`);
            return [];
    }
}

module.exports = { parseLockFile, MAX_LOCKFILE_BYTES };
