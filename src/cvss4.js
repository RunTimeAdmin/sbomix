'use strict';

/**
 * CVSS v4.0 base score, by the method and score table that FIRST publishes:
 * https://www.first.org/cvss/v4-0/specification-document (section 8).
 *
 * Base metrics only. Those that are not part of the base score take the values the
 * specification gives for "not defined", which leaves 60 of the 270 table entries.
 */

// Scores by EQ1+EQ2, then EQ3+EQ6, for [EQ4 = 1, EQ4 = 2].
const SCORES = {
    '00': { '00': [10, 9.3], '01': [9.6, 9], '10': [9.3, 8.8], '11': [9.2, 8], '21': [7.9, 6.9] },
    '01': { '00': [9.5, 9.2], '01': [9.1, 8.1], '10': [9.2, 8.4], '11': [8.2, 7], '21': [7.1, 6.3] },
    '10': { '00': [9.4, 8.7], '01': [8.9, 7.5], '10': [8.6, 7.2], '11': [7.6, 5.7], '21': [6.5, 5.3] },
    '11': { '00': [9, 7.7], '01': [7.7, 6.6], '10': [7.4, 6.1], '11': [5.9, 5.2], '21': [5.8, 2.3] },
    '20': { '00': [8.6, 7], '01': [7.4, 5.4], '10': [7.2, 5.3], '11': [5.7, 3.6], '21': [4.7, 2.4] },
    '21': { '00': [7.3, 5.4], '01': [5.5, 4.3], '10': [6.1, 4.6], '11': [5.1, 1.8], '21': [2.4, 1] },
};
// Depth of each level of EQ1 and of EQ3+EQ6, and of EQ4 = 1.
const DEPTH = { eq1: [1, 4], impact: [7, 8], eq4: 5 };

/**
 * @param {string} [vector]
 * @returns {number | null}  null for anything but a complete v4.0 vector
 */
function cvss4Score(vector) {
    if (typeof vector !== 'string' || !vector.startsWith('CVSS:4.0/')) return null;
    const m = Object.fromEntries(vector.split('/').slice(1).map((part) => part.split(':')));
    // Steps below the worst value of each metric.
    const steps   = (orders) => Object.entries(orders).map(([metric, order]) => [...order].indexOf(m[metric]));
    const exploit = steps({ AV: 'NALP', PR: 'NLH', UI: 'NPA' });
    const complex = steps({ AC: 'LH', AT: 'NP' });
    const impact  = steps({ VC: 'HLN', VI: 'HLN', VA: 'HLN' });
    const later   = steps({ SC: 'HLN', SI: 'HLN', SA: 'HLN' });
    if ([exploit, complex, impact, later].flat().includes(-1)) return null;
    if ([...impact, ...later].every((n) => n === 2)) return 0;

    const sum = (list) => list.reduce((a, b) => a + b, 0);
    const eq1 = sum(exploit) === 0 ? 0 : exploit[0] === 3 || !exploit.includes(0) ? 2 : 1;
    const eq2 = sum(complex) === 0 ? 0 : 1;
    const eq3 = impact[0] === 0 && impact[1] === 0 ? 0 : impact.includes(0) ? 1 : 2;
    const eq4 = later.includes(0) ? 0 : 1;   // index into the pairs above
    const at  = (a, b, c, d) => SCORES[`${a}${b}`][c][d];
    const own = ['00', '10', '21'][eq3];
    const score = at(eq1, eq2, own, eq4);

    // The score drops towards the next level down of each group, by how far the
    // vector is below the worst one in its own level, averaged over those groups.
    const drops = [0];   // exploit maturity: there is a lower level, at distance 0
    if (eq1 < 2)   drops.push((score - at(eq1 + 1, eq2, own, eq4)) * (sum(exploit) - eq1) / DEPTH.eq1[eq1]);
    if (eq2 === 0) drops.push(0);
    if (eq3 < 2) {
        const next = eq3 === 0 ? Math.max(at(eq1, eq2, '01', eq4), at(eq1, eq2, '10', eq4)) : at(eq1, eq2, '11', eq4);
        drops.push((score - next) * (sum(impact) - eq3) / DEPTH.impact[eq3]);
    }
    if (eq4 === 0) drops.push((score - at(eq1, eq2, own, 1)) * sum(later) / DEPTH.eq4);
    return Math.round(Math.max(0, score - sum(drops) / drops.length) * 10) / 10;
}

module.exports = { cvss4Score };
