'use strict';

// CISA's Known Exploited Vulnerabilities catalog, through Katzilla. The CLI uses
// this file. The API's database side is in src/api/services/kevService.js.

const KEV_URL = 'https://api.katzilla.dev/agents/security/actions/cisa-kev';

// The catalog's entries, or null if KATZILLA_API_KEY is not set.
async function fetchKEVList() {
    const key = process.env.KATZILLA_API_KEY;
    if (!key) return null;

    const res = await fetch(KEV_URL, {
        method:  'POST',
        headers: { 'X-API-Key': key, 'Content-Type': 'application/json' },
        body:    '{}',
        signal:  AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`KEV fetch: HTTP ${res.status}`);
    const { data } = await res.json();
    return data?.vulnerabilities ?? [];
}

// Returns a Set<cveId> or null if KATZILLA_API_KEY is not set.
async function fetchKEVSet() {
    const vulns = await fetchKEVList();
    return vulns && new Set(vulns.map(v => v.cveID));
}

module.exports = { fetchKEVSet, fetchKEVList };
