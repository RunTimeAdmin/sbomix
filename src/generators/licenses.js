'use strict';

/**
 * Tells SPDX license ids and expressions from any other text a package has as its license.
 */

// The ids that CycloneDX 1.6 allows: first the licenses, then the exceptions
const IDS        = require('./spdxLicenseIds.json');
const FIRST      = IDS.indexOf('389-exception');
const LICENSES   = new Set(IDS.slice(0, FIRST).map((id) => id.toLowerCase()));
const EXCEPTIONS = new Set(IDS.slice(FIRST).map((id) => id.toLowerCase()));

// The id as SPDX writes it, by lower case name
const LICENSE_IDS = new Map(IDS.map((id) => [id.toLowerCase(), id]));

// "MIT", "Apache-2.0+" or "(MIT OR GPL-2.0 WITH Classpath-exception-2.0) AND ISC"
function isExpression(text) {
    let depth  = 0;
    let before = 'start';   // what comes before this word: 'start', 'license', 'with' or 'end'
    for (const word of text.match(/[()]|[^\s()]+/g) || []) {
        const id = word.toLowerCase();
        if (before === 'start') {
            if (word === '(') depth++;
            else if (LICENSES.has(id) || LICENSES.has(id.replace(/\+$/, ''))) before = 'license';
            else return false;
        } else if (before === 'with') {
            if (!EXCEPTIONS.has(id)) return false;
            before = 'end';
        } else if (word === 'AND' || word === 'OR') {
            before = 'start';
        } else if (word === 'WITH' && before === 'license') {
            before = 'with';
        } else {
            if (word !== ')' || depth-- === 0) return false;
            before = 'end';
        }
    }
    return depth === 0 && (before === 'license' || before === 'end');
}

module.exports = { LICENSE_IDS, isExpression };
