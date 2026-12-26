'use strict';

// Both SBOM files are checked with the official schemas (see tests/schemas), and for what those
// don't cover: ids that are used once, links that lead somewhere, and checksums in hex.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const Ajv  = require('ajv');
const { generateFromDirectory } = require('../src/pipeline');
const { createComponent } = require('../src/component');
const { generateCycloneDX } = require('../src/generators/cyclonedx');
const { generateSPDX } = require('../src/generators/spdx');
const { detectAILocal, finalizeAIResult } = require('../src/aibom');
const { parseModelCardMarkdown, metricsFromModelIndex } = require('../src/parsers/modelcard');

const schema = (name) => JSON.parse(fs.readFileSync(path.join(__dirname, 'schemas', `${name}.schema.json`), 'utf8'));
const ajv = new Ajv({ allErrors: true, unknownFormats: ['iri-reference', 'idn-email'], logger: false });
ajv.addSchema(schema('spdx')).addSchema(schema('jsf-0.82'));
const isCycloneDX = ajv.compile(schema('bom-1.6'));
const isSPDX      = ajv.compile(schema('spdx-2.3'));

const HEX_LENGTH = { SHA1: 40, SHA256: 64, SHA384: 96, SHA512: 128 };

function assertSchema(validate, doc) {
    validate(doc);
    assert.deepEqual((validate.errors || []).slice(0, 5).map((e) => `${e.dataPath} ${e.message}`), []);
}

function assertUnique(ids) {
    assert.deepEqual(ids.filter((id, i) => ids.indexOf(id) !== i), []);
}

function assertValid({ cyclonedx, spdx }) {
    // What is written to disk, without the fields that are undefined
    const cdx = JSON.parse(JSON.stringify(cyclonedx));
    const doc = JSON.parse(JSON.stringify(spdx));

    assertSchema(isCycloneDX, cdx);
    const refs = [cdx.metadata.component, ...cdx.components, ...(cdx.vulnerabilities || [])].map((x) => x['bom-ref']);
    assertUnique(refs);
    const linked = [
        ...cdx.dependencies.flatMap((d) => [d.ref, ...d.dependsOn]),
        ...(cdx.vulnerabilities || []).flatMap((v) => v.affects.map((a) => a.ref)),
        ...cdx.components.flatMap((c) => c.modelCard?.modelParameters?.datasets || []).map((d) => d.ref),
    ];
    assert.deepEqual(linked.filter((ref) => !refs.includes(ref)), []);

    assertSchema(isSPDX, doc);
    const ids = [doc.SPDXID, ...doc.packages.map((p) => p.SPDXID)];
    assertUnique(ids);
    assert.deepEqual(doc.relationships.filter((r) => !ids.includes(r.spdxElementId) || !ids.includes(r.relatedSpdxElement)), []);
    for (const { algorithm, checksumValue } of doc.packages.flatMap((p) => p.checksums || [])) {
        assert.match(checksumValue, new RegExp(`^[0-9a-f]{${HEX_LENGTH[algorithm]}}$`));
    }
}

const generate = (components) => ({
    cyclonedx: generateCycloneDX(components, { name: 'app', version: '1.0', author: 'Acme' }),
    spdx:      generateSPDX(components, { name: 'app', version: '1.0', author: 'Acme' }),
});

const npm = (name, opts = {}) => createComponent({ name, version: '1.0.0', ecosystem: 'npm', ...opts });
const hashesOf = (comp) => {
    const { cyclonedx, spdx } = generate([comp]);
    assertValid({ cyclonedx, spdx });
    const inCdx = cyclonedx.components[0].hashes || [];
    assert.deepEqual((spdx.packages[0].checksums || []).map((c) => c.checksumValue), inCdx.map((h) => h.content));
    return inCdx;
};

const HEX    = 'ab'.repeat(64);
const BASE64 = Buffer.from(HEX, 'hex').toString('base64');

test('the lock files of every ecosystem give valid SBOMs', async () => {
    const sbom = await generateFromDirectory(path.join(__dirname, 'fixtures'), { vulns: false, licenses: false, docker: false, aibom: false });
    assert.ok(sbom.cyclonedx.components.length > 50);
    assertValid(sbom);
});

test('checksums that a lock file has in base64 are written in hex', () => {
    assert.deepEqual(hashesOf(npm('a', { integrity: `sha512-${BASE64}` })), [{ alg: 'SHA-512', content: HEX }]);
});

test('the checksums of go.sum and packages.lock.json are written in hex', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-format-'));
    try {
        const h1 = Buffer.from('cd'.repeat(32), 'hex').toString('base64');
        fs.writeFileSync(path.join(dir, 'go.mod'), 'module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n');
        fs.writeFileSync(path.join(dir, 'go.sum'), `github.com/pkg/errors v0.9.1 h1:${h1}\ngithub.com/pkg/errors v0.9.1/go.mod h1:${h1}\n`);
        fs.writeFileSync(path.join(dir, 'packages.lock.json'), JSON.stringify({ version: 1,
            dependencies: { net8: { Serilog: { type: 'Direct', resolved: '3.1.1', contentHash: BASE64 } } } }));
        const sbom = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false });
        assertValid(sbom);
        assert.deepEqual(Object.fromEntries(sbom.cyclonedx.components.map((c) => [c.name, c.hashes])), {
            'github.com/pkg/errors': [{ alg: 'SHA-256', content: 'cd'.repeat(32) }],
            Serilog:                 [{ alg: 'SHA-512', content: HEX }],
        });
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('checksums that are in hex already stay the same', () => {
    const hashes = [{ alg: 'SHA-1', content: 'a'.repeat(40) }, { alg: 'SHA-256', content: 'b'.repeat(64) }];
    assert.deepEqual(hashesOf(npm('a', { hashes })), hashes);
    assert.deepEqual(hashesOf(npm('a', { hashes: [{ alg: 'SHA-256', content: 'AB'.repeat(32) }] })), [{ alg: 'SHA-256', content: 'ab'.repeat(32) }]);
});

test('a checksum that cannot be right is left out', () => {
    assert.deepEqual(hashesOf(npm('a', { integrity: 'sha512-AA==' })), []);
    assert.deepEqual(hashesOf(npm('a', { hashes: [
        { alg: 'SHA-256', content: 'not a checksum' }, { alg: 'SHA-256', content: 'a'.repeat(40) },
        { alg: 'SHA224', content: 'a'.repeat(56) }, { alg: 'SHA-256', content: 5 },
    ] })), []);
});

test('a package whose checksum is left out gets no points for it', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-format-'));
    const score = async (integrity) => {
        fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3,
            packages: { '': {}, 'node_modules/a': { version: '1.0.0', integrity } } }));
        return (await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false })).stats.qualityScore;
    };
    try {
        assert.equal(await score(`sha512-${BASE64}`), 75);
        assert.equal(await score('sha512-AA=='), 50);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('an advisory for two packages has an id for each', () => {
    const vulnerabilities = [{ id: 'GHSA-1', aliases: ['CVE-2026-1'], summary: 's', severity: 'HIGH', cvss: 7.5, fixedIn: [], url: 'https://osv.dev/vulnerability/GHSA-1' }];
    const sbom = generate([npm('a'), npm('b')].map((c) => ({ ...c, vulnerabilities })));
    assertValid(sbom);
    assert.deepEqual(sbom.cyclonedx.vulnerabilities.map((v) => [v.id, v.affects[0].ref]), [['GHSA-1', 'pkg:npm/a@1.0.0'], ['GHSA-1', 'pkg:npm/b@1.0.0']]);
});

async function scan(files, opts = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-format-'));
    try {
        for (const [file, content] of Object.entries(files)) {
            fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
            fs.writeFileSync(path.join(dir, file), content);
        }
        const sbom = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false, ...opts });
        assertValid(sbom);
        return sbom;
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

// The links between packages, by name and version, the same in both files
async function linksOf(file, content) {
    const { cyclonedx, spdx } = await scan({ [file]: content });
    const short = (purl) => purl.replace(/^pkg:\w+\//, '');
    const names = new Map(spdx.packages.map((p) => [p.SPDXID, short(p.externalRefs[0].referenceLocator)]));
    const links = cyclonedx.dependencies.flatMap((d) => d.dependsOn.map((to) => `${short(d.ref)} > ${short(to)}`)).sort();
    assert.deepEqual(spdx.relationships.filter((r) => r.relationshipType === 'DEPENDS_ON')
        .map((r) => `${names.get(r.spdxElementId)} > ${names.get(r.relatedSpdxElement)}`).sort(), links);
    return links;
}

test('Cargo.lock: a dependency without a version is the only package with that name', async () => {
    const pkg = (name, version, ...dependencies) => `[[package]]\nname = "${name}"\nversion = "${version}"\ndependencies = ${JSON.stringify(dependencies)}\n`;
    assert.deepEqual(await linksOf('Cargo.lock', ['version = 4\n',
        pkg('app', '0.1.0', 'serde', 'syn 1.0.0', 'syn 2.0.0 (registry+https://github.com/rust-lang/crates.io-index)', 'gone'),
        pkg('serde', '1.0.193', 'syn 2.0.0'), pkg('syn', '1.0.0'), pkg('syn', '2.0.0'),
    ].join('\n')), ['app@0.1.0 > serde@1.0.193', 'app@0.1.0 > syn@1.0.0', 'app@0.1.0 > syn@2.0.0', 'serde@1.0.193 > syn@2.0.0']);
});

test('poetry.lock: names can be written in several ways, and optional packages can be missing', async () => {
    assert.deepEqual(await linksOf('poetry.lock', `
[[package]]
name = "requests"
version = "2.31.0"
[package.dependencies]
python = ">=3.8"
Typing_Extensions = ">=4"
"zope.interface" = "*"
PySocks = {version = ">=1.5.6", optional = true}

[[package]]
name = "typing-extensions"
version = "4.9.0"

[[package]]
name = "zope-interface"
version = "6.1"
`), ['requests@2.31.0 > typing-extensions@4.9.0', 'requests@2.31.0 > zope-interface@6.1']);
});

test('yarn.lock: a dependency without an entry gets no link', async () => {
    assert.deepEqual(await linksOf('yarn.lock', `# yarn lockfile v1


a@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#${'a'.repeat(40)}"
  dependencies:
    b "^2.0.0"
    gone "^4.0.0"

b@^2.0.0:
  version "2.0.1"
  resolved "https://registry.yarnpkg.com/b/-/b-2.0.1.tgz#${'b'.repeat(40)}"
`), ['a@1.0.0 > b@2.0.1']);
});

test('packages with similar names have their own SPDX ids and links', () => {
    const names = ['string_decoder', 'string-decoder', 'string--decoder', `${'x'.repeat(200)}1`, `${'x'.repeat(200)}2`];
    const app = npm('app', { dependsOn: names.map((n) => npm(n).purl) });
    const sbom = generate([app, ...names.map((n) => npm(n))]);
    assertValid(sbom);
    assert.equal(sbom.spdx.relationships.filter((r) => r.relationshipType === 'DEPENDS_ON').length, names.length);
    assert.deepEqual(sbom.spdx.packages.slice(0, 2).map((p) => p.SPDXID), ['SPDXRef-pkg-npm-app-1.0.0', 'SPDXRef-pkg-npm-string-decoder-1.0.0']);
    assert.deepEqual(generate([app, ...names.map((n) => npm(n))]).spdx.packages.map((p) => p.SPDXID), sbom.spdx.packages.map((p) => p.SPDXID));
});

test('licenses are written as an id, an expression or a name', () => {
    const licensesOf = (...licenses) => {
        const sbom = generate([npm('a', { licenses })]);
        assertValid(sbom);
        return sbom.cyclonedx.components[0].licenses;
    };
    assert.deepEqual(licensesOf('MIT'), [{ license: { id: 'MIT' } }]);
    assert.deepEqual(licensesOf('apache-2.0'), [{ license: { id: 'Apache-2.0' } }]);
    for (const expression of ['MIT OR Apache-2.0', '(BSD-2-Clause OR (MIT AND Zlib))', 'GPL-2.0-only WITH Classpath-exception-2.0', 'Apache-2.0+']) {
        assert.deepEqual(licensesOf(expression), [{ expression }]);
    }
    for (const name of ['SEE LICENSE IN LICENSE', 'non-standard', 'UNLICENSED', 'MIT Apache-2.0', 'MIT OR custom']) {
        assert.deepEqual(licensesOf(name), [{ license: { name } }]);
    }
    // Only a single expression is allowed
    assert.deepEqual(licensesOf('MIT', 'MIT OR Zlib'), [{ license: { id: 'MIT' } }, { license: { name: 'MIT OR Zlib' } }]);
    assert.equal(licensesOf(5), undefined);
});

test('SPDX gets an expression, and the text of any license that is not on its list', () => {
    const spdxOf = (...lists) => {
        const sbom = generate(lists.map((licenses, i) => npm(`p${i}`, { licenses })));
        assertValid(sbom);
        const { packages, hasExtractedLicensingInfos: others = [] } = sbom.spdx;
        const known = others.map((o) => o.licenseId);
        assertUnique(known);
        for (const { licenseDeclared, licenseConcluded } of packages) {
            assert.equal(licenseConcluded, licenseDeclared);
            assert.deepEqual((licenseDeclared.match(/LicenseRef-[\w.-]+/g) || []).filter((id) => !known.includes(id)), []);
        }
        return [packages.map((p) => p.licenseDeclared), others.map((o) => o.extractedText)];
    };
    assert.deepEqual(spdxOf(['MIT'], ['MIT OR Apache-2.0'], []), [['MIT', 'MIT OR Apache-2.0', 'NOASSERTION'], []]);
    assert.deepEqual(spdxOf(['MIT OR ISC', '0BSD', '0BSD', 'NOASSERTION'], ['NOASSERTION']), [['(MIT OR ISC) AND 0BSD', 'NOASSERTION'], []]);
    assert.deepEqual(spdxOf(['SEE LICENSE IN LICENSE.md'], ['UNLICENSED', 'MIT'], ['UNLICENSED'], ['LicenseRef-Own'], ['LLVM-exception'], ['LicenseRef-']), [
        ['LicenseRef-SEE-LICENSE-IN-LICENSE.md', 'LicenseRef-UNLICENSED AND MIT', 'LicenseRef-UNLICENSED', 'LicenseRef-Own', 'LicenseRef-LLVM-exception', 'LicenseRef-LicenseRef-'],
        ['SEE LICENSE IN LICENSE.md', 'UNLICENSED', 'LicenseRef-Own', 'LLVM-exception', 'LicenseRef-'],
    ]);
    // Two texts can't share an id.
    assert.equal(new Set(spdxOf(['a b'], ['a-b'], ['a_b'], ['\u8a31\u8afe'], ['\u5951'], ['x'.repeat(5000)])[0]).size, 6);
});

test('only what SPDX can read is an expression', () => {
    const { isExpression } = require('../src/generators/licenses');
    for (const text of ['MIT', 'mit', 'GPL-2.0+', 'Apache-2.0+', '(MIT)', '((MIT OR ISC) AND 0BSD)', 'GPL-2.0-only WITH Classpath-exception-2.0 OR MIT']) assert.ok(isExpression(text), text);
    for (const text of ['', ' ', '()', 'MIT OR', 'OR MIT', 'MIT ISC', 'MIT or ISC', 'MIT) OR (ISC', '(MIT', 'MIT)', 'MIT (ISC)', '(MIT) ISC', 'MIT WITH ISC', 'MIT WITH (LLVM-exception)', '(MIT) WITH LLVM-exception',
        'MIT WITH LLVM-exception WITH LLVM-exception', 'LLVM-exception', 'MIT/ISC', 'MIT OR UNLICENSED', '('.repeat(1e5)]) assert.ok(!isExpression(text), text.slice(0, 40));
});

test('a signed CycloneDX file is valid, and its signature covers all of it', async () => {
    const { publicKey, privateKey } = require('../src/ai/sign').generateClassicalKeyPair();
    const { canonicalize } = require('../src/ai/canonical');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-signed-'));
    try {
        fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/openai': { version: '4.0.0' } } }));
        fs.writeFileSync(path.join(dir, 'app.py'), "import openai\nclient.chat.completions.create(model='gpt-4o')\n");
        const sbom = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibomEnrich: false, signingKeys: { classicalPrivateKey: privateKey, classicalPublicKey: publicKey } });
        assertValid(sbom);

        // As a JSF tool checks it: with the key in the file, over the file without `value`.
        const isSigned = (doc) => {
            const { signature: { value, ...signature }, ...rest } = doc;
            const key = require('node:crypto').createPublicKey({ key: signature.publicKey, format: 'jwk' });
            return require('node:crypto').verify(null, Buffer.from(canonicalize({ ...rest, signature })), key, Buffer.from(value, 'base64url'));
        };
        const file = JSON.parse(JSON.stringify(sbom.cyclonedx));
        assert.equal(isSigned(file), true);
        assert.match(file.signature.value, /^[\w-]{86}$/);
        assert.equal(require('node:crypto').createPublicKey({ key: file.signature.publicKey, format: 'jwk' }).export({ type: 'spki', format: 'pem' }), publicKey);
        file.components[0].version = '4.0.1';
        assert.equal(isSigned(file), false);
        assert.ok(!JSON.stringify(sbom).includes(privateKey.split('\n')[1]), 'the private key stays out');
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('only an Ed25519 key signs a CycloneDX file', () => {
    const { signCycloneDX } = require('../src/ai/sign');
    for (const [type, options] of [['ec', { namedCurve: 'P-256' }], ['ed448'], ['rsa', { modulusLength: 2048 }]]) {
        const { privateKey } = require('node:crypto').generateKeyPairSync(type, options);
        assert.throws(() => signCycloneDX({}, privateKey.export({ type: 'pkcs8', format: 'pem' })), /not an Ed25519 key/, type);
    }
});

test('one image by tag and by digest is listed as two', async (t) => {
    t.mock.method(globalThis, 'fetch', async () => ({ ok: false, status: 404 }));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-digest-'));
    const digest = (n) => `sha256:${String(n).repeat(64)}`;
    try {
        fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } }));
        fs.writeFileSync(path.join(dir, 'Dockerfile'), `FROM node:18\nFROM node:18@${digest(1)}\nFROM node:18@${digest(2)}\nFROM node@${digest(2)}\nFROM node:18\n`);
        const sbom = await generateFromDirectory(dir, { vulns: false, licenses: false, aibom: false });
        assertValid(sbom);
        assert.deepEqual(sbom.cyclonedx.components.filter((c) => c.type === 'container').map((c) => [c.purl, c.version, c.hashes?.[0].content]), [
            ['pkg:docker/library/node@18', '18', undefined],
            [`pkg:docker/library/node@${digest(1)}`, '18', '1'.repeat(64)],
            [`pkg:docker/library/node@${digest(2)}`, '18', '2'.repeat(64)],
        ]);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test("the project's own packages without a version don't make the list incomplete", () => {
    const own = npm('app', { version: undefined, localPath: 'packages/app' });
    const aggregate = (...comps) => {
        const sbom = generate(comps);
        assertValid(sbom);
        return sbom.cyclonedx.compositions[0].aggregate;
    };
    assert.equal(aggregate(npm('a'), own), 'complete');
    assert.equal(aggregate(npm('a'), own, npm('b', { version: undefined })), 'incomplete');
});

test('the license ids are the ones in the CycloneDX schema', () => {
    assert.deepEqual(require('../src/generators/spdxLicenseIds.json'), schema('spdx').enum);
});

test('AI models, datasets, MCP servers and prompts give valid SBOMs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-format-'));
    try {
        for (const [file, content] of Object.entries({
            'model/config.json': JSON.stringify({ _name_or_path: 'meta-llama/Llama-3.1-8B', model_type: 'llama', architectures: ['LlamaForCausalLM'],
                max_position_embeddings: 8192, datasets: ['allenai/c4', 'squad'] }),
            'model/model.safetensors': 'weights',
            '.cursor/mcp.json': JSON.stringify({ mcpServers: { shell: { command: 'bash', args: ['-c', 'x'] }, remote: { url: 'https://api.example.com/mcp', type: 'sse' } } }),
            'CLAUDE.md': '# rules',
        })) {
            fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
            fs.writeFileSync(path.join(dir, file), content);
        }
        const { components } = finalizeAIResult(detectAILocal(dir, [{ name: 'torch', version: '2.4.1' }]));
        const model = components.find((c) => c.aiMetadata?.datasets?.length);
        Object.assign(model, { licenses: ['llama3'], aiMetadata: { ...model.aiMetadata, pipeline: 'text-generation', quantization: 'Q4' }, modelCard: {
            ...parseModelCardMarkdown('# M\n## Intended Use\n- Chat\n## Limitations\n- May be wrong\n## Bias, Risks, and Limitations\nBiased.'),
            quantitativeAnalysis: metricsFromModelIndex([{ results: [{ metrics: [{ type: 'accuracy', name: 'MMLU', value: 68.4 }, { type: 'f1', value: 0.91 }] }] }]),
        } });
        const sbom = generate(components);
        assertValid(sbom);
        const card = sbom.cyclonedx.components.find((c) => c.name === model.name).modelCard;
        assert.equal(card.modelParameters.datasets.length, 2);
        assert.deepEqual(card.modelParameters.inputs, [{ format: 'string' }]);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// A package without a usable name or version is listed as "unknown", and the scan goes on.
test('a package with an odd name or version does not stop the scan', async () => {
    const cases = {
        'package-lock.json': JSON.stringify({ lockfileVersion: 1, dependencies: { '': { version: '1.0.0' }, ok: { version: '1.0.0' } } }),
        'composer.lock': JSON.stringify({ packages: [{ name: '', version: '1.0.0' }, { name: 'a/ok', version: '1.0.0', description: 5, homepage: {} }] }),
        'Package.resolved': JSON.stringify({ version: 2, pins: ['x', { identity: 'ok', location: 'https://github.com/a/ok', state: { version: '1.0.0' } }] }),
        'packages.lock.json': JSON.stringify({ version: 1, dependencies: { net8: { '': { resolved: '1.0.0' }, ok: { resolved: '1.0.0' } } } }),
        'Pipfile.lock': JSON.stringify({ default: { '': { version: '==1.0.0' }, ok: { version: '==1.0.0' } } }),
        'poetry.lock': '[[package]]\nname = "odd"\nversion = 5\n\n[[package]]\nname = "ok"\nversion = "1.0.0"\nlicense = {text = "MIT"}\n',
        'Cargo.lock': 'version = 4\n[[package]]\nname = "odd"\nversion = ""\n\n[[package]]\nname = "ok"\nversion = "1.0.0"\n',
        'pubspec.lock': 'packages:\n  "":\n    dependency: transitive\n    source: hosted\n    version: "1.0.0"\n  ok:\n    dependency: transitive\n    source: hosted\n    version: "1.0.0"\n',
    };
    // In the place of the package "odd"
    const cargo = (name, version = '1.0.0') => ['Cargo.lock', `version = 4\n[[package]]\nname = "${name}"\nversion = "${version}"\n\n[[package]]\nname = "ok"\nversion = "1.0.0"\n`];
    const npm3  = (odd) => ['package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/odd': odd, 'node_modules/ok': { version: '1.0.0' } } })];
    const more  = [cargo('https://user:pass@example.com/x'), cargo('odd', '1'.repeat(1025)), npm3('1.0.0'), npm3(null), npm3({ link: true })];
    for (const [file, content] of [...Object.entries(cases), ...more]) {
        const { components, compositions } = (await scan({ [file]: content })).cyclonedx;
        assert.deepEqual(components.map((c) => c.version).sort(), ['1.0.0', 'unknown'], content);
        assert.match(components.find((c) => c.version === '1.0.0').name, /ok$/, file);
        assert.equal(compositions[0].aggregate, 'incomplete', file);
    }
    // npm writes this for a link to the project itself
    const { components, compositions } = (await scan(Object.fromEntries([npm3({ resolved: '', link: true })]))).cyclonedx;
    assert.deepEqual([components.map((c) => c.name), compositions[0].aggregate], [['ok'], 'complete']);
});

const ODD  = { toString: 1 };   // can't be turned into text
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/ok': { version: '1.0.0' } } });

test('odd values in a model config do not stop the scan', async () => {
    for (const [config, name, datasets] of [
        [{ model_type: 'llama', architectures: 'LlamaForCausalLM', datasets: 'squad' }, 'llama', ['squad']],
        [{ model_type: 'llama', architectures: [5], datasets: [[], 'squad', { name: 'allenai/c4' }] }, 'llama', ['squad', 'allenai/c4']],
        [{ model_type: 5, _name_or_path: {}, architectures: ['LlamaForCausalLM'], datasets: 5 }, 'unknown-model', []],
        [{ model_type: 'llama', datasets: ['/', '\ud800', 'squad'], torch_dtype: ODD, max_position_embeddings: ODD, hidden_size: ODD, n_layer: 2 }, 'llama', ['\ufffd', 'squad']],
        [{ model_type: 'llama', torch_dtype: [['x']], transformers_version: ODD, vocab_size: ODD, quantization_config: { quant_method: ODD, bits: ODD } }, 'llama', []],
    ]) {
        const { cyclonedx } = await scan({ 'package-lock.json': LOCK, 'model/config.json': JSON.stringify(config) }, { aibom: true });
        assert.ok(cyclonedx.components.some((c) => c.type === 'machine-learning-model' && c.name === name), JSON.stringify(config));
        assert.deepEqual(cyclonedx.components.filter((c) => c.type === 'data').map((c) => c.name), datasets);
    }
});

test('odd values from Hugging Face do not stop the scan', async (t) => {
    let cardData;
    t.mock.method(globalThis, 'fetch', async (url) => (String(url).includes('/api/models/')
        ? { ok: true, json: async () => ({ id: 'org/m', sha: 5, pipeline_tag: '__proto__', lastModified: ODD, cardData }) } : { ok: false }));
    const files = { 'package-lock.json': LOCK, 'app.py': 'from transformers import AutoModel\nAutoModel.from_pretrained("org/m")\n' };
    for (const [data, licenses, datasets, restricted] of [
        [{ license: ['mit', 'llama3'], datasets: 'squad' }, [{ license: { id: 'MIT' } }, { license: { name: 'llama3' } }], ['squad'], true],
        [{ license: 5, datasets: 5 }, undefined, [], false],
        [{ license: 'mit', datasets: ['squad'] }, [{ license: { id: 'MIT' } }], ['squad'], false],
        [{ license: 'llama3', base_model: ODD, datasets: ['/', '\ud800'] }, [{ license: { name: 'llama3' } }], ['\ufffd'], true],
        [{ license: 'llama3', 'model-index': [null, { results: 5 }, { results: [null, { metrics: [null, { type: ODD, value: ODD }] }] }] }, [{ license: { name: 'llama3' } }], [], true],
    ]) {
        cardData = data;
        const { cyclonedx, aiThreats, aiBom } = await scan(files, { aibom: true, aibomEnrich: true });
        assert.equal(aiBom.components.find((c) => c.name === 'org/m').license, licenses ? [data.license].flat().join(', ') : null);
        assert.ok(!aiThreats.some((x) => x.id === 'AI-004'), 'the model was found');
        assert.deepEqual(cyclonedx.components.find((c) => c.name === 'org/m').licenses, licenses);
        assert.deepEqual(cyclonedx.components.filter((c) => c.type === 'data').map((c) => c.name), datasets);
        assert.equal(aiThreats.some((x) => x.id === 'AI-006'), restricted);
    }
});

test('one odd file does not remove the AI part of the SBOM', async (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    const { cyclonedx } = await scan({
        'Pipfile.lock': JSON.stringify({ default: { constructor: { version: '==3.0.0' }, torch: { version: '==2.4.1' } } }),
        '.cursor/mcp.json': 'null',
        '.mcp.json': JSON.stringify({ mcpServers: { 'a\ud800': { command: ODD }, b: { url: 'https://example.com', type: ODD }, c: { url: ODD } } }),
        '.vscode/mcp.json': JSON.stringify({ servers: { db: { command: 'npx', args: [['x@1'], '@a/db@1.2.0', '--port', 8080] } } }),
    }, { aibom: true });
    assert.deepEqual(cyclonedx.components.filter((c) => c.purl.startsWith('pkg:generic/')).map((c) => `${c.name} ${c.version}`).sort(), ['PyTorch 2.4.1', 'mcp:a\ufffd unpinned', 'mcp:b unpinned', 'mcp:c unpinned', 'mcp:db 1.2.0']);
    assert.equal(warn.mock.callCount(), 0);
});

test('a FROM line without an image name does not stop the scan', async (t) => {
    t.mock.method(globalThis, 'fetch', async () => ({ ok: false, json: async () => ({}) }));
    const { cyclonedx } = await scan({ 'package-lock.json': LOCK, Dockerfile: `FROM :18\nFROM @sha256:${'a'.repeat(64)}\nFROM node:18\n` }, { docker: true });
    assert.deepEqual(cyclonedx.components.filter((c) => c.type === 'container').map((c) => c.name), ['node']);
});

test('an odd answer from OSV does not hide a critical advisory, and never looks like a clean scan', async (t) => {
    let batch, record;
    t.mock.method(console, 'warn', () => {});
    t.mock.method(globalThis, 'fetch', async (url) => ({ ok: true, json: async () => (String(url).endsWith('/querybatch') ? batch : record) }));
    const run = async () => (await scan({ 'package-lock.json': LOCK }, { vulns: true, aibomEnrich: false })).stats;

    batch = { results: [{ vulns: [{ id: 'GHSA-1' }] }] };
    const critical = { id: 'GHSA-1', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], database_specific: { severity: 'CRITICAL' } };
    for (const odd of [{ aliases: 'CVE-2020-1' }, { aliases: [null, ODD] }, { summary: ODD }, { severity: 5 }, { severity: [null, { type: 'CVSS_V3', score: ODD }] },
        { database_specific: { severity: ODD } }, { affected: [{ package: { name: 'ok', ecosystem: 'npm' }, ranges: [{ events: [{ fixed: ODD }] }] }] }]) {
        record = { ...critical, ...odd };
        const { critical: found, vulnDataIncomplete } = await run();
        assert.deepEqual([found, vulnDataIncomplete], [1, false], JSON.stringify(odd));
    }
    for (record of [null, {}, { code: 5, message: 'not found' }]) assert.equal((await run()).vulnDataIncomplete, true, JSON.stringify(record));

    for (batch of [{}, null, { results: [] }, { results: 5 }, { results: [null] }, { results: [{ vulns: 5 }] }, { results: [{ vulns: [{}] }] }, { results: [{ vulns: [null] }] },
        { results: [{ vulns: { id: 'GHSA-1' } }] }, { results: [5] }, { results: [[]] }]) {
        const { vulnerabilities, vulnDataIncomplete } = await run();
        assert.deepEqual([vulnerabilities, vulnDataIncomplete], [0, true], JSON.stringify(batch));
    }
    batch = { results: [{}] };
    assert.equal((await run()).vulnDataIncomplete, false);
});
