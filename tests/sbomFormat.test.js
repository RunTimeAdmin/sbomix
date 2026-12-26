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

// The links between packages, by name and version, the same in both files
async function linksOf(file, content) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-format-'));
    try {
        fs.writeFileSync(path.join(dir, file), content);
        const sbom = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false, aibom: false });
        assertValid(sbom);
        const short = (purl) => purl.replace(/^pkg:\w+\//, '');
        const names = new Map(sbom.spdx.packages.map((p) => [p.SPDXID, short(p.externalRefs[0].referenceLocator)]));
        const links = sbom.cyclonedx.dependencies.flatMap((d) => d.dependsOn.map((to) => `${short(d.ref)} > ${short(to)}`)).sort();
        assert.deepEqual(sbom.spdx.relationships.filter((r) => r.relationshipType === 'DEPENDS_ON')
            .map((r) => `${names.get(r.spdxElementId)} > ${names.get(r.relatedSpdxElement)}`).sort(), links);
        return links;
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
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
