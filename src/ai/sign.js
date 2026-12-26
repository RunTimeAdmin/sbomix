'use strict';

/**
 * Cryptographic signing for AI BOM model lineage.
 *
 * Design goal: a post-quantum-ready signature over the lineage attestation, with
 * an honest capability model rather than a fake "PQC works everywhere" stub.
 *
 * Three signer tiers, selected at runtime:
 *
 *   1. classical  — Ed25519. Always available in Node 18+. Baseline integrity.
 *   2. pqc-native — ML-DSA-65 / SLH-DSA. Available only when Node is built
 *                   against OpenSSL 3.5+ (or an OQS provider is loaded). Detected
 *                   at startup; absent on OpenSSL 3.0.x.
 *   3. pqc-extern — delegates to an external PQC CLI (e.g. liboqs / oqs-provider)
 *                   configured via SBOMIX_PQC_SIGN_CMD. Lets an OpenSSL-3.0 host
 *                   still produce a real Dilithium/SPHINCS+ signature.
 *
 * Recommended posture is HYBRID (NIST SP 800-208 / BSI migration guidance):
 * Ed25519 ⊕ ML-DSA-65 — a verifier that passes requirePqc accepts only if both
 * signatures are valid. Without it, a missing PQC signature is reported, not refused.
 * This protects against both a classical break and a future quantum break
 * without betting on either algorithm alone.
 *
 * Output is JSON Signature Format (JSF), the scheme CycloneDX 1.6 references in
 * its top-level `signature` field.
 */

const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { canonicalize } = require('./canonical');

// Candidate PQC algorithms, in preference order. Names match OpenSSL 3.5 / OQS.
const PQC_CANDIDATES = ['ml-dsa-65', 'ml-dsa-44', 'slh-dsa-sha2-128s'];

// ── Capability detection (run once) ───────────────────────────────────────────

function detectNativePQC() {
    for (const alg of PQC_CANDIDATES) {
        try {
            crypto.generateKeyPairSync(alg);
            return alg;
        } catch { /* not supported by this OpenSSL build */ }
    }
    return null;
}

const NATIVE_PQC_ALG = detectNativePQC();

/**
 * Report what this host can do, so callers and audit logs can record the
 * actual cryptographic posture instead of assuming.
 */
function capabilities() {
    return {
        classical:   'ed25519',
        nativePQC:   NATIVE_PQC_ALG,                              // string | null
        externalPQC: !!process.env.SBOMIX_PQC_SIGN_CMD,
        opensslVersion: process.versions.openssl,
        hybridAvailable: !!(NATIVE_PQC_ALG || process.env.SBOMIX_PQC_SIGN_CMD),
    };
}

// ── Key handling ──────────────────────────────────────────────────────────────

/** Generate an Ed25519 keypair (PEM strings). */
function generateClassicalKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding:  { type: 'spki',  format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    return { publicKey, privateKey, algorithm: 'ed25519' };
}

// ── Low-level signers ─────────────────────────────────────────────────────────

function signClassical(bytes, privateKeyPem) {
    // Ed25519 signs the message directly (no pre-hash, algorithm = null)
    const sig = crypto.sign(null, bytes, privateKeyPem);
    return sig.toString('base64');
}

function verifyClassical(bytes, sigB64, publicKeyPem) {
    return crypto.verify(null, bytes, publicKeyPem, Buffer.from(sigB64, 'base64'));
}

function signNativePQC(bytes, privateKeyPem) {
    const sig = crypto.sign(null, bytes, privateKeyPem);
    return sig.toString('base64');
}

function verifyNativePQC(bytes, sigB64, publicKeyPem) {
    return crypto.verify(null, bytes, publicKeyPem, Buffer.from(sigB64, 'base64'));
}

/**
 * External PQC signer. SBOMIX_PQC_SIGN_CMD receives the canonical bytes on
 * stdin and must print a base64 signature on stdout. This is the escape hatch
 * for hosts on OpenSSL 3.0 that have liboqs/oqs-provider available as a CLI.
 * Write it as a JSON array when the path or an argument has a space in it:
 * ["C:\\Program Files\\oqs\\sign.exe", "--key", "my key.pem"]
 */
function signExternalPQC(bytes) {
    const cmd = process.env.SBOMIX_PQC_SIGN_CMD;
    if (!cmd) throw new Error('SBOMIX_PQC_SIGN_CMD not configured');
    const [bin, ...args] = cmd.trim().startsWith('[') ? JSON.parse(cmd) : cmd.trim().split(/\s+/);
    const out = execFileSync(bin, args, { input: bytes, maxBuffer: 1 << 20 });
    return out.toString('utf8').trim();
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Sign a document and return a JSF-style signature block.
 *
 * @param {object} doc                 - the object to sign (e.g. lineage attestation)
 * @param {object} keys
 * @param {string} keys.classicalPrivateKey - Ed25519 private key PEM
 * @param {string} [keys.classicalPublicKey] - Ed25519 public key PEM (embedded for verification)
 * @param {string} [keys.pqcPrivateKey]      - native PQC private key PEM (if nativePQC available)
 * @param {string} [keys.pqcPublicKey]       - native PQC public key PEM
 * @param {object} [opts]
 * @param {boolean} [opts.hybrid=true]  - also attach a PQC signature when possible
 * @returns {object} JSF signature: { algorithm, value, publicKey, pqc? }
 */
function signDocument(doc, keys, opts = {}) {
    const hybrid = opts.hybrid !== false;
    const bytes  = Buffer.from(canonicalize(doc), 'utf8');

    if (!keys?.classicalPrivateKey) {
        throw new Error('signDocument: classicalPrivateKey is required');
    }

    const signature = {
        algorithm: 'Ed25519',
        value:     signClassical(bytes, keys.classicalPrivateKey),
        ...(keys.classicalPublicKey ? { publicKey: keys.classicalPublicKey } : {}),
        signedAt:  new Date().toISOString(),
    };

    if (hybrid) {
        if (NATIVE_PQC_ALG && keys.pqcPrivateKey) {
            signature.pqc = {
                algorithm: NATIVE_PQC_ALG.toUpperCase(),
                provider:  'openssl-native',
                value:     signNativePQC(bytes, keys.pqcPrivateKey),
                ...(keys.pqcPublicKey ? { publicKey: keys.pqcPublicKey } : {}),
            };
        } else if (process.env.SBOMIX_PQC_SIGN_CMD) {
            signature.pqc = {
                algorithm: process.env.SBOMIX_PQC_ALG || 'ML-DSA-65',
                provider:  'external-cli',
                value:     signExternalPQC(bytes),
            };
        } else {
            // Honest: no PQC available on this host. Record it instead of faking.
            signature.pqc = {
                status: 'unavailable',
                reason: `host OpenSSL ${process.versions.openssl} has no ML-DSA/SLH-DSA and ` +
                        'SBOMIX_PQC_SIGN_CMD is not set — classical signature only',
            };
        }
    }

    return signature;
}

/**
 * Sign a CycloneDX BOM with JSF, as its schema asks for: the signature covers the whole
 * file, itself without its `value`. The schema has no place for a PQC signature.
 *
 * @param {object} bom                      - the finished BOM; gets a `signature`
 * @param {string} classicalPrivateKey      - Ed25519 private key PEM
 */
function signCycloneDX(bom, classicalPrivateKey) {
    const { kty, crv, x } = crypto.createPublicKey(classicalPrivateKey).export({ format: 'jwk' });
    if (crv !== 'Ed25519') throw new Error('signCycloneDX: classicalPrivateKey is not an Ed25519 key');
    bom.signature = { algorithm: 'Ed25519', publicKey: { kty, crv, x } };
    const bytes = Buffer.from(canonicalize(bom), 'utf8');
    bom.signature.value = crypto.sign(null, bytes, classicalPrivateKey).toString('base64url');
}

/**
 * Verify a JSF signature block against a document.
 *
 * `valid` needs the signer's public key from the caller. The key inside the
 * signature proves nothing about who signed: anyone who changes the document can
 * sign it again and embed their own. Without opts.publicKey the embedded key is
 * still checked and reported as `classical`, but `valid` stays false.
 *
 * @param {object}  doc
 * @param {object}  signature
 * @param {object}  [opts]
 * @param {string}  [opts.publicKey]     - the signer's Ed25519 public key PEM, obtained separately
 * @param {string}  [opts.pqcPublicKey]  - the signer's PQC public key PEM, obtained separately
 * @param {boolean} [opts.requirePqc=false] - refuse unless the PQC signature verifies too
 * @returns {{ valid: boolean, classical: boolean, pqc: 'valid'|'invalid'|'absent'|'unverifiable', reason?: string }}
 */
function verifyDocument(doc, signature, opts = {}) {
    const bytes = Buffer.from(canonicalize(doc), 'utf8');

    const pub = opts.publicKey || signature.publicKey;
    if (!pub) return { valid: false, classical: false, pqc: 'absent', reason: 'no public key' };

    let classical = false;
    try { classical = verifyClassical(bytes, signature.value, pub); }
    catch (e) { return { valid: false, classical: false, pqc: 'absent', reason: e.message }; }

    let pqc = 'absent';
    if (signature.pqc) {
        if (signature.pqc.status === 'unavailable') {
            pqc = 'absent';
        } else if (opts.pqcPublicKey && NATIVE_PQC_ALG) {
            try {
                pqc = verifyNativePQC(bytes, signature.pqc.value, opts.pqcPublicKey) ? 'valid' : 'invalid';
            } catch { pqc = 'invalid'; }
        } else {
            // PQC signature present, but no key from the caller or no native alg here
            pqc = 'unverifiable';
        }
    }

    let reason;
    if (!classical)                                reason = 'signature does not match';
    else if (!opts.publicKey)                      reason = 'no trusted public key given (opts.publicKey)';
    else if (pqc === 'invalid')                    reason = 'PQC signature does not match';
    else if (opts.requirePqc && pqc !== 'valid')   reason = `PQC signature required but ${pqc}`;
    return { valid: !reason, classical, pqc, ...(reason ? { reason } : {}) };
}

module.exports = {
    capabilities,
    generateClassicalKeyPair,
    signDocument,
    signCycloneDX,
    verifyDocument,
    NATIVE_PQC_ALG,
};
