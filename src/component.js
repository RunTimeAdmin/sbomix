'use strict';

/**
 * Internal component representation shared by all parsers.
 * One Component = one package (direct or transitive).
 */

// Values from outside can be of any type, also where the format has a text.
const text = (value) => (typeof value === 'string' && value ? value.toWellFormed() : null);
// The names in a field that can hold one, or a list of names or of { name }
const names = (value) => [value].flat().map((v) => text(v?.name ?? v)).filter((name) => /[^/]/.test(name ?? ''));

// "https://host/x", "//user@host/x" or "user:x@host/x", but not a folder like "/data//llama"
const LINK = /^https?:|:\/\/|^\/\/[^/]*@|^[^/:@]*:[^/\\@]*@[^/@]+\//i;

// "?key=value" and "?x&key=value", but not "?rev"
const QUERY = /\?[^?=]*=.*/s;

// A model or dataset can be a link too, and is listed by its address.
function linkAddress(name) {
    if (!LINK.test(name ?? '')) return name && name.replace(QUERY, '');
    const link = URL.parse(name);
    return link && !link.pathname.includes('@') ? `${link.protocol}//${link.host}${link.pathname}` : null;
}

const UNKNOWN = 'unknown';

// A git or tarball link in place of a name or version can hold an access token, so no
// link goes into the SBOM. A package without a version counts as not checked.
// Composer's "dev-feature/login" is a branch.
const isLink = (version) => /[/@\\:?%]/.test(version) && !/^dev-[^@\\:?%]*$/.test(version);
// CycloneDX allows 1,024 characters
const safeVersion = (version) => (!text(version) || version.length > 1024 || isLink(version) ? UNKNOWN : version);

// "https://host/x", also with one slash, with backslashes or encoded
const PART_OF_LINK = /\/\/|[:\\]|%3a/i;
// "token@host.example/x" looks like name@version
const LOGIN = /^[^/@]+@(?=\w[^/:@]*\.)[^/:@]+[/:]/;
function safeName(name) {
    if (!text(name) || LOGIN.test(name)) return UNKNOWN;
    const plain = name.split(/[?#][^?#=]*=/, 1)[0];   // without "?key=value"
    if (!PART_OF_LINK.test(plain) && !/.@[^@]*@/s.test(plain)) return plain || UNKNOWN;
    const before = /^@?[^@]*/.exec(plain)[0];   // "lib@git+https://..." -> "lib"
    return PART_OF_LINK.test(before) ? UNKNOWN : before;
}

// The address of a homepage, without a login
function safeHomepage(value) {
    const link = text(value) && URL.parse(value);
    if (!/^https?:$/.test(link?.protocol)) return '';
    if (!link.username && !link.password) return value;
    link.username = '';
    link.password = '';
    return link.href;
}

const EXACT   = /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;   // "1.2.3-rc.1", not a range or a link

function makePurl(ecosystem, rawName, rawVersion) {
    const name    = safeName(rawName);
    const version = safeVersion(rawVersion);
    switch (ecosystem) {
        case 'npm': {
            // scoped packages: @scope/name -> pkg:npm/%40scope%2Fname@version
            // A "%" in a name is encoded too, or "%40scope%2Fname" would have the same purl.
            const text    = name.replace(/%/g, '%25');
            const encoded = text.startsWith('@')
                ? text.replace('@', '%40').replace('/', '%2F')
                : text;
            return `pkg:npm/${encoded}@${version}`;
        }
        case 'pypi':
            // normalize: underscores and hyphens are equivalent in PyPI
            return `pkg:pypi/${name.replace(/_/g, '-').toLowerCase()}@${version}`;
        case 'cargo':
            return `pkg:cargo/${name}@${version}`;
        case 'golang':
            return `pkg:golang/${name}@${version}`;
        case 'maven':
            // name expected as "groupId/artifactId"
            return `pkg:maven/${name}@${version}`;
        case 'nuget':
            return `pkg:nuget/${name}@${version}`;
        case 'gem':
            return `pkg:gem/${name}@${version}`;
        case 'composer':
            return `pkg:composer/${name}@${version}`;
        case 'swift':
            // name is host-qualified: "github.com/apple/swift-algorithms"
            return `pkg:swift/${name}@${version}`;
        case 'pub':
            return `pkg:pub/${name}@${version}`;
        default:
            return `pkg:generic/${name}@${version}`;
    }
}

function parseIntegritySRI(integrity) {
    if (typeof integrity !== 'string') return [];
    // SRI format: "sha512-<base64> sha256-<base64>" (space-separated)
    return integrity.split(/\s+/).flatMap((tok) => {
        const m = tok.match(/^(sha\d+)-(.+)$/i);
        if (!m) return [];
        const algMap = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
        const alg = algMap[m[1].toLowerCase()];
        return alg ? [{ alg, content: m[2] }] : [];
    });
}

const DIGEST_BYTES = { 'MD5': 16, 'SHA-1': 20, 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 };

/**
 * The hashes as both SBOM formats want them: in hex. npm, Go and NuGet lock files have them in
 * base64. One with the wrong length for its algorithm is left out.
 *
 * @param {Array<{alg,content}>} [hashes]
 * @returns {Array<{alg,content}>}
 */
function hexHashes(hashes = []) {
    return hashes.flatMap(({ alg, content }) => {
        if (typeof content !== 'string') return [];
        const length = DIGEST_BYTES[alg] * 2;
        const isHex  = content.length === length && /^[0-9a-f]+$/i.test(content);
        const hex    = isHex ? content.toLowerCase() : Buffer.from(content, 'base64').toString('hex');
        return hex.length === length ? [{ alg, content: hex }] : [];
    });
}

/**
 * Create a normalised component object.
 *
 * @param {object} opts
 * @param {string} opts.name
 * @param {string} opts.version
 * @param {'npm'|'pypi'|'cargo'|'golang'} opts.ecosystem
 * @param {'required'|'optional'|'dev'} [opts.scope]
 * @param {string[]} [opts.licenses]       SPDX expression strings
 * @param {Array<{alg,content}>} [opts.hashes]
 * @param {string[]} [opts.dependsOn]      purls of immediate deps
 * @param {string} [opts.description]
 * @param {string} [opts.homepage]
 * @param {string} [opts.integrity]        SRI string (npm lockfiles) — parsed automatically
 * @param {string} [opts.localPath]        its folder, for a package of the project itself
 * @returns {object}
 */
function createComponent(opts) {
    const { ecosystem } = opts;
    const name    = safeName(opts.name);
    // The version of a package that nobody can name says nothing, and would count as checked
    const version = name === UNKNOWN && opts.name !== UNKNOWN ? UNKNOWN : safeVersion(opts.version);
    const purl = makePurl(ecosystem, name, version);
    const hashes = [
        ...(opts.hashes || []),
        ...parseIntegritySRI(opts.integrity || ''),
    ];
    return {
        type: 'library',
        name,
        version,
        ecosystem,
        purl,
        scope: opts.scope || 'required',
        licenses: (opts.licenses || []).filter(text),
        hashes,
        dependsOn: opts.dependsOn || [],
        description: text(opts.description) || '',
        homepage: safeHomepage(opts.homepage),
        ...(opts.localPath && { properties: [{ name: LOCAL_PATH, value: safeName(opts.localPath) }] }),
    };
}

// A package of the project itself can have the name of a public one that is something else,
// so it isn't looked up. In the SBOM, this property marks it.
const LOCAL_PATH = 'sbomix:localPath';
const isLocal = (comp) => Array.isArray(comp?.properties) && comp.properties.some((p) => p?.name === LOCAL_PATH);

// Stands for whatever is in the part of a lock file that can't be read. Without a version
// it counts as not checked, so the scan doesn't look complete.
const unreadPart = (ecosystem) => createComponent({ name: UNKNOWN, version: UNKNOWN, ecosystem });

module.exports = { text, names, LINK, LOGIN, QUERY, linkAddress, createComponent, unreadPart, isLocal, makePurl, parseIntegritySRI, hexHashes, UNKNOWN, EXACT };
