'use strict';

const fs = require('fs');
const { createComponent, unreadPart } = require('../component');

/**
 * Parse gradle.lockfile (Gradle dependency locking).
 *
 * Enable in build.gradle with:
 *   dependencyLocking { lockAllConfigurations() }
 * Then generate with:
 *   ./gradlew dependencies --write-locks
 *
 * Format: group:artifact:version=config1,config2,...
 *   com.fasterxml.jackson.core:jackson-databind:2.15.3=compileClasspath,runtimeClasspath
 *   junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath
 *   empty=annotationProcessor   (configurations with nothing in them)
 */
function parseGradleLock(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const components = [];
    let isIncomplete = false;

    for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('empty=')) continue;

        const eqIdx  = trimmed.indexOf('=');
        const parts  = trimmed.slice(0, Math.max(eqIdx, 0)).split(':');
        if (parts.length !== 3 || parts.includes('')) {
            isIncomplete = true;
            continue;
        }

        const [groupId, artifactId, version] = parts;
        const configurations = trimmed.slice(eqIdx + 1).split(',').map(s => s.trim()).filter(Boolean);

        // Mark as dev if every configuration is test/annotation-processor only
        const isTestOnly = configurations.length > 0 && configurations.every(c => {
            const lc = c.toLowerCase();
            return lc.startsWith('test') || lc === 'annotationprocessor';
        });

        components.push(createComponent({
            name:      `${groupId}/${artifactId}`,
            version,
            ecosystem: 'maven',
            hashes:    [],
            license:   null,
            scope:     isTestOnly ? 'dev' : 'required',
        }));
    }

    if (isIncomplete) components.push(unreadPart('maven'));
    return components;
}

module.exports = { parseGradleLock };
