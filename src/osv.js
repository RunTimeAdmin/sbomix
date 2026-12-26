'use strict';

/**
 * OSV (Open Source Vulnerabilities) enricher.
 * https://osv.dev/docs/
 *
 * Batches all components into a single POST to the OSV batch API, which answers
 * with advisory ids only, then reads each advisory once for its severity, aliases
 * and fix versions. Results are attached to components in-place.
 *
 * Ecosystem mapping: our internal names -> OSV ecosystem names.
 */

const { cvss4Score } = require('./cvss4');
const { text } = require('./component');

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL  = 'https://api.osv.dev/v1/vulns/';
const OSV_ECOSYSTEM = {
    npm:      'npm',
    pypi:     'PyPI',
    cargo:    'crates.io',
    golang:   'Go',
    maven:    'Maven',
    nuget:    'NuGet',
    gem:      'RubyGems',
    composer: 'Packagist',
    pub:      'Pub',
    swift:    'SwiftURL',
};

/**
 * Enrich an array of components with vulnerability data from OSV.
 * Modifies components in place, adds `vulnerabilities` array.
 *
 * @param {object[]} components
 * @param {{ timeout?: number }} [opts]
 * @returns {Promise<{ incomplete: boolean }>}  incomplete: some packages could not be
 *          looked up, so findings or their severities may be missing
 */
async function enrichWithOSV(components, opts = {}) {
    const timeout = opts.timeout || 10_000;

    // Deduplicate by ecosystem:name@version — common in monorepos with shared deps.
    // We query each unique package once and fan results back to all duplicates.
    const groups = new Map();
    for (const comp of components) {
        if (!OSV_ECOSYSTEM[comp.ecosystem]) continue;
        const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
        const existing = groups.get(key);
        if (existing) {
            existing.targets.push(comp);
        } else {
            groups.set(key, { representative: comp, targets: [comp] });
        }
    }
    if (groups.size === 0) return { incomplete: false };

    const unique = [...groups.values()].map((g) => g.representative);

    const queries = unique.map((comp) => ({
        version: osvVersion(comp),
        package: { name: osvName(comp), ecosystem: OSV_ECOSYSTEM[comp.ecosystem] },
    }));
    const { ids, incomplete } = await queryIds(queries, timeout);
    const details    = await fetchDetails(ids.flat(), timeout);
    const advisories = new Map();
    for (const id of new Set(ids.flat())) advisories.set(id, toVuln(id, details.get(id)));

    // An SBOM can hold a million (package, advisory) pairs. Work out each advisory's
    // fixes once per package name, and let other requests run in between.
    const fixesByName = new Map();
    let lastPause = Date.now();
    for (let i = 0; i < unique.length; i++) {
        const comp = unique[i];
        const name = `${comp.ecosystem}:${comp.name}`;
        if (!fixesByName.has(name)) fixesByName.set(name, new Map());
        const fixes     = fixesByName.get(name);
        const installed = parseVersion(queries[i].version);
        comp.vulnerabilities = ids[i].map((id) => {
            if (!fixes.has(id)) fixes.set(id, fixesFor(details.get(id), comp));
            return {
                ...advisories.get(id),
                fixedIn: fixes.get(id).filter((f) => compareVersions(f, installed) > 0).map((f) => f.text),
            };
        });
        if (Date.now() - lastPause > 25) {
            await new Promise(setImmediate);
            lastPause = Date.now();
        }
    }

    // Fan vulnerability results from the representative back to all duplicates
    for (const { representative, targets } of groups.values()) {
        const vulns = representative.vulnerabilities || [];
        for (const target of targets) {
            if (target !== representative) target.vulnerabilities = vulns;
        }
    }
    return { incomplete: incomplete || details.size < advisories.size };
}

const LOOKUP_BUDGET_MS = 60_000;
const MAX_FAILURES     = 50;

/**
 * Advisory ids for each query, in the same order.
 *
 * @param {{ version: string, package: { name: string, ecosystem: string } }[]} queries
 * @param {number} timeout  per request, ms
 * @returns {Promise<{ ids: string[][], incomplete: boolean }>}
 */
async function queryIds(queries, timeout) {
    const ids = queries.map(() => []);
    const run = { failures: 0, firstFailure: 0, lost: 0, reason: '' };
    const valid   = queries.map((query, i) => ({ query, found: ids[i] })).filter((o) => isValidQuery(o.query));
    const skipped = queries.length - valid.length;
    for (let i = 0; i < valid.length; i += 1000) {
        let open = valid.slice(i, i + 1000);
        while (open.length > 0) {
            const results = await postBatch(open.map((o) => o.query), timeout, run);
            open = open.filter((o, n) => {
                for (const v of results[n]?.vulns || []) o.found.push(v.id);
                o.query = { ...o.query, page_token: results[n]?.next_page_token };
                return o.query.page_token;   // a long answer comes in pages
            });
        }
    }
    if (run.lost > 0) {
        console.warn(`[sbomix] OSV could not look up ${run.lost} package${run.lost === 1 ? '' : 's'} (${run.reason}) — their vulnerabilities are missing`);
    }
    if (skipped > 0) {
        console.warn(`[sbomix] ${skipped} package${skipped === 1 ? ' was' : 's were'} not checked for vulnerabilities (no exact version, or not a valid name)`);
    }
    return { ids, incomplete: run.lost > 0 || skipped > 0 };
}

// OSV refuses these, and the whole batch with them. Without a version it answers with
// every advisory the package ever had. Swift packages are listed by repository address.
function isValidQuery({ version, package: { name, ecosystem } }) {
    return version !== '' && name !== '' && (ecosystem !== 'SwiftURL' || name.includes('/')) && Buffer.byteLength(name) <= 1500 && name.isWellFormed() && version.isWellFormed();
}

// One result for each query. Without advisories it is {}.
function isAnswer(results, count) {
    return Array.isArray(results) && results.length === count
        && results.every((r) => r && typeof r === 'object' && !Array.isArray(r)
            && Array.isArray(r.vulns ?? []) && (r.vulns ?? []).every((v) => text(v?.id)));
}

// One query OSV can't take fails its whole batch, so a failed batch is split to lose
// only that one. When everything fails, OSV is
// down: stop after MAX_FAILURES, or LOOKUP_BUDGET_MS after the first failure.
async function postBatch(queries, timeout, run) {
    const giveUp = run.failures >= MAX_FAILURES || (run.failures > 0 && Date.now() - run.firstFailure > LOOKUP_BUDGET_MS);
    if (!giveUp) {
        try {
            const res = await fetch(OSV_BATCH_URL, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ queries }),
                signal: AbortSignal.timeout(timeout),
            });
            if (res.ok) {
                const { results } = await res.json();
                if (isAnswer(results, queries.length)) return results;
            }
            run.reason = res.ok ? 'unexpected answer' : `HTTP ${res.status}`;
        } catch (err) {
            run.reason = err.message;
        }
        if (run.failures++ === 0) run.firstFailure = Date.now();
        if (queries.length > 1) {
            const mid = queries.length >> 1;
            return (await Promise.all([
                postBatch(queries.slice(0, mid), timeout, run),
                postBatch(queries.slice(mid), timeout, run),
            ])).flat();
        }
    }
    run.lost += queries.length;
    return queries.map(() => null);
}

function osvName(comp) {
    // PyPI names are case-insensitive and normalised to lowercase with hyphens
    const name = String(comp.name ?? '');
    if (comp.ecosystem === 'pypi') return name.replace(/_/g, '-').toLowerCase();
    if (comp.ecosystem === 'maven') return name.replace('/', ':');
    return name;
}

// The installed release, or '' for a range, a branch or a git URL. OSV answers those
// too, with advisories that may not apply.
function osvVersion(comp) {
    let version = String(comp.version ?? '');
    if (comp.ecosystem === 'gem') version = version.replace(/-.*/, '');   // 1.16.5-x86_64-linux
    if (comp.ecosystem === 'composer' && version.endsWith('-dev')) return '';       // a branch: 8.x-dev
    return /\d/.test(version) && !/^dev-|[\s,*<>=~^|$:/()[\]{}]/i.test(version) ? version : '';
}

const DETAIL_CONCURRENCY = 20;
const DETAIL_BUDGET_MS   = 60_000;

/**
 * Read the full record of each advisory. A record that fails is tried once more.
 *
 * shortcut: stops after DETAIL_BUDGET_MS (about 4,000 records) and leaves the rest
 * without a severity, with a warning. Upgrade to a local cache of OSV records if a
 * real repository ever gets there.
 *
 * @param {string[]} ids
 * @param {number} timeout  per request, ms
 * @returns {Promise<Map<string, object>>}  id -> OSV record
 */
async function fetchDetails(ids, timeout) {
    const unique   = [...new Set(ids)];
    const details  = new Map();
    const deadline = Date.now() + DETAIL_BUDGET_MS;
    const queue    = unique.values();   // shared, so each worker takes the next id

    const worker = async () => {
        for (const id of queue) {
            for (let attempt = 0; attempt < 2 && !details.has(id) && Date.now() < deadline; attempt++) {
                try {
                    const res = await fetch(OSV_VULN_URL + encodeURIComponent(id), { signal: AbortSignal.timeout(timeout) });
                    const record = res.ok && await res.json();
                    if (text(record?.id)) details.set(id, record);
                } catch { /* tried again, then counted below */ }
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(DETAIL_CONCURRENCY, unique.length) }, worker));

    const missing = unique.length - details.size;
    if (missing > 0) {
        console.warn(`[sbomix] OSV gave no details for ${missing} of ${unique.length} advisories — their severity is unknown`);
    }
    return details;
}

/**
 * The parts of an OSV record we use. Only the id for a record that could not be
 * read, or that has a shape we don't expect.
 */
function toVuln(id, record) {
    const vuln = { id, aliases: [], summary: '', severity: severityOf(id), cvss: null, fixedIn: [], url: `https://osv.dev/vulnerability/${id}` };
    try {
        vuln.aliases  = [record.aliases].flat().filter(text);
        vuln.summary  = text(record.summary) || '';
        const vector  = (type) => text([record.severity].flat().find((s) => s?.type === type)?.score);
        vuln.cvss     = cvss3Score(vector('CVSS_V3'));
        vuln.severity = severityOf(id, vuln.cvss ?? cvss4Score(vector('CVSS_V4')), text(record.database_specific?.severity) || '');
    } catch { /* keep what was read */ }
    return vuln;
}

// The higher of the CVSS score (v3, or v4 without one) and the rating the advisory gives
// itself (GitHub's do). Malware reports have neither.
const LEVELS = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
function severityOf(id, score = null, ownRating = '') {
    if (id.startsWith('MAL-')) return 'CRITICAL';
    const byScore = score === null ? 0 : score >= 9.0 ? 4 : score >= 7.0 ? 3 : score >= 4.0 ? 2 : 1;
    const own     = LEVELS.indexOf(String(ownRating).toUpperCase().replace('MODERATE', 'MEDIUM'));
    return LEVELS[Math.max(byScore, own)];
}

// Base score from a CVSS v3.0 or v3.1 vector: https://www.first.org/cvss/v3.1/specification-document (7.1, 7.4)
const CVSS3 = {
    AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 },
    PR: { N: 0.85, L: 0.62, H: 0.27 }, PR_CHANGED: { N: 0.85, L: 0.68, H: 0.5 }, CIA: { H: 0.56, L: 0.22, N: 0 },
};
function cvss3Score(vector) {
    if (!/^CVSS:3\.[01]\//.test(vector || '')) return null;
    const m = Object.fromEntries(vector.split('/').slice(1).map((part) => part.split(':')));
    const changed = m.S === 'C';
    const [av, ac, pr, ui, c, i, a] = [CVSS3.AV[m.AV], CVSS3.AC[m.AC], CVSS3[changed ? 'PR_CHANGED' : 'PR'][m.PR],
        CVSS3.UI[m.UI], CVSS3.CIA[m.C], CVSS3.CIA[m.I], CVSS3.CIA[m.A]];

    const iss    = 1 - (1 - c) * (1 - i) * (1 - a);
    const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
    const total  = impact + 8.22 * av * ac * pr * ui;
    if (Number.isNaN(total)) return null;   // a metric is missing or unknown
    if (impact <= 0) return 0;

    // The specification's Roundup: up to one decimal, without floating point noise.
    const n = Math.round(Math.min(changed ? 1.08 * total : total, 10) * 100_000);
    return n % 10_000 === 0 ? n / 100_000 : (Math.floor(n / 10_000) + 1) / 10;
}

// Versions of this package that fix the advisory, lowest first. A record can also
// cover other packages and git commits.
function fixesFor(record, comp) {
    const plain = (name) => (comp.ecosystem === 'pypi' ? name.replace(/[-_.]+/g, '-') : name).toLowerCase();
    const name  = plain(osvName(comp));
    const fixes = new Set();
    try {
        for (const { package: p, ranges } of record.affected || []) {
            if (p.ecosystem !== OSV_ECOSYSTEM[comp.ecosystem] || plain(p.name) !== name) continue;
            for (const range of ranges || []) {
                if (range.type === 'GIT') continue;
                for (const { fixed } of range.events || []) if (text(fixed)) fixes.add(fixed);
            }
        }
    } catch { /* unexpected shape: keep what was read */ }
    return [...fixes].map(parseVersion).sort(compareVersions);
}

function parseVersion(text) {
    const [, nums, rest] = String(text).match(/^v?([\d.]*)([^+]*)/);
    return { text, nums: nums.split('.').map(Number), rest };
}

// shortcut: numbers first, then a pre-release sorts before its release. Enough to
// order one package's releases; use each ecosystem's own rules if a wrong fix shows up.
function compareVersions(x, y) {
    for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
        const d = (x.nums[i] || 0) - (y.nums[i] || 0);
        if (d) return d;
    }
    if (!x.rest || !y.rest) return (x.rest ? 0 : 1) - (y.rest ? 0 : 1);
    return x.rest.localeCompare(y.rest, 'en', { numeric: true });
}

module.exports = { enrichWithOSV, queryIds, fetchDetails, toVuln, cvss3Score };
