'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');

const { detectAILocal, finalizeAIResult, fetchHFMeta } = require('../src/aibom');
const { parseMCPConfig } = require('../src/parsers/agentic');
const { hashWeightFile, parseHFConfig, scanEnvFilesForModels } = require('../src/parsers/aimodel');
const { generateFromDirectory, writeOutputs } = require('../src/pipeline');
const { formatAiBomReport } = require('../src/aibomReport');
const { buildAgentTrustReport } = require('../src/agentTrustReport');
const { generateCycloneDX, validateCycloneDX } = require('../src/generators/cyclonedx');
const { assessCompliance } = require('../src/ai/compliance');
const { parseModelCardMarkdown, metricsFromModelIndex } = require('../src/parsers/modelcard');

let root;

before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-aibom-'));
    const snap = path.join(root, 'models', 'llama', 'snap');
    fs.mkdirSync(snap, { recursive: true });
    fs.mkdirSync(path.join(root, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(root, 'prompts'), { recursive: true });

    fs.writeFileSync(path.join(snap, 'config.json'), JSON.stringify({
        _name_or_path: 'meta-llama/Llama-3.1-8B', model_type: 'llama',
        architectures: ['LlamaForCausalLM'], torch_dtype: 'bfloat16',
        hidden_size: 4096, num_hidden_layers: 32, vocab_size: 128256,
        max_position_embeddings: 8192, datasets: ['allenai/c4', 'tiiuae/falcon-refinedweb'],
    }));
    fs.writeFileSync(path.join(snap, 'model.safetensors'), Buffer.alloc(4096, 7));
    fs.writeFileSync(path.join(root, '.cursor', 'mcp.json'), JSON.stringify({
        mcpServers: {
            filesystem: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
            shell:      { command: 'bash', args: ['-c', 'x'] },
            remote:     { url: 'https://api.example.com/mcp', type: 'sse' },
            github:     { command: 'npx', args: ['@modelcontextprotocol/server-github@1.2.0'], env: { GITHUB_TOKEN: 'x' } },
        },
    }));
    fs.writeFileSync(path.join(root, 'prompts', 'system.prompt'), 'You are an agent.');
    fs.writeFileSync(path.join(root, 'CLAUDE.md'), '# rules');
});

after(() => { try { fs.rmSync(root, { recursive: true, force: true }); } catch { /* ignore */ } });

// ── Pillar 1: weight hashing + architecture/params ────────────────────────────

test('hashWeightFile returns a SHA-256 over file contents', () => {
    const f = path.join(root, 'models', 'llama', 'snap', 'model.safetensors');
    const h = hashWeightFile(f);
    assert.strictEqual(h.alg, 'SHA-256');
    assert.match(h.content, /^[0-9a-f]{64}$/);
    assert.strictEqual(h.sizeBytes, 4096);
});

test('hashWeightFile skips files over the size cap', () => {
    const f = path.join(root, 'models', 'llama', 'snap', 'model.safetensors');
    const h = hashWeightFile(f, 100);
    assert.strictEqual(h.skipped, true);
});

test('parseHFConfig extracts architecture, params, datasets', () => {
    const cfg = parseHFConfig(path.join(root, 'models', 'llama', 'snap', 'config.json'));
    assert.deepStrictEqual(cfg.architectures, ['LlamaForCausalLM']);
    assert.ok(cfg.paramCountEstimate > 0);
    assert.strictEqual(cfg.contextLength, 8192);
    assert.deepStrictEqual(cfg.datasets, ['allenai/c4', 'tiiuae/falcon-refinedweb']);
});

test('detectAILocal attaches a SHA-256 weight hash to the model component', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const model = res.components.find(c => c.aiMetadata.role === 'model-weights');
    assert.ok(model.hashes.some(h => h.alg === 'SHA-256'));
});

// ── Pillar 2: datasets as PURLs ───────────────────────────────────────────────

test('datasets become data components with huggingface PURLs', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const datasets = res.components.filter(c => c.aiMetadata.role === 'dataset');
    assert.strictEqual(datasets.length, 2);
    assert.ok(datasets.every(d => d.type === 'data'));
    assert.ok(datasets.some(d => d.purl === 'pkg:huggingface/dataset/allenai/c4@unknown'));
});

// ── Pillar 3: framework versions ──────────────────────────────────────────────

test('framework components carry the detected version', () => {
    const res = finalizeAIResult(detectAILocal(root, [{ name: 'torch', version: '2.4.1' }]));
    const torch = res.components.find(c => c.name === 'PyTorch');
    assert.strictEqual(torch.version, '2.4.1');
    assert.strictEqual(torch.purl, 'pkg:generic/pytorch@2.4.1');
});

// api-sdk components must not collide with the plain library purl for the
// same package — deduplicateComponents() in generators/cyclonedx.js keeps
// first-occurrence-by-purl, and the plain library entry is always added
// first (pipeline.js), so a shared purl silently dropped the AI component
// from every CycloneDX output. Regression for that bug.
test('api-provider component purl does not collide with its own library entry', () => {
    const res = finalizeAIResult(detectAILocal(root, [{ name: 'anthropic', version: '0.40' }]));
    const apiComp = res.components.find(c => c.aiMetadata.role === 'api-provider');
    assert.strictEqual(apiComp.name, 'Anthropic API');
    assert.notStrictEqual(apiComp.purl, 'pkg:pypi/anthropic@0.40');

    const plainLib = { type: 'library', name: 'anthropic', version: '0.40', ecosystem: 'pypi',
        purl: 'pkg:pypi/anthropic@0.40', licenses: [], hashes: [], dependsOn: [], vulnerabilities: [] };
    const cdx = generateCycloneDX([plainLib, apiComp], { name: 'app', version: '1.0' });

    assert.strictEqual(cdx.components.length, 2, 'both the library and the API-provider component must survive');
    const survivedApi = cdx.components.find(c => c.name === 'Anthropic API');
    assert.ok(survivedApi, 'Anthropic API component must not be deduped away');
    assert.ok(survivedApi.properties.some(p => p.name === 'sbomix:ai:provider' && p.value === 'Anthropic'));
});

// ── Pillar 4: agentic detection ───────────────────────────────────────────────

test('parseMCPConfig flags shell, broad-fs, unpinned, and remote authority', () => {
    const servers = parseMCPConfig(path.join(root, '.cursor', 'mcp.json'));
    const byName = Object.fromEntries(servers.map(s => [s.name, s]));
    assert.strictEqual(byName.shell.authority.shellAccess, true);
    assert.strictEqual(byName.filesystem.authority.broadFilesystem, true);
    assert.strictEqual(byName.filesystem.authority.unpinnedSource, true);
    assert.strictEqual(byName.github.authority.unpinnedSource, false); // pinned @1.2.0
    assert.strictEqual(byName.remote.transport, 'sse');
    assert.strictEqual(byName.github.requiresAuth, true);
});

test('detectAILocal emits agentic threats and a Least Agency score', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const ids = new Set(res.threats.map(t => t.id));
    assert.ok(ids.has('AI-009'), 'excessive agency');   // shell + broad fs
    assert.ok(ids.has('AI-010'), 'unpinned MCP');
    assert.ok(ids.has('AI-011'), 'unauthenticated remote');
    assert.ok(ids.has('AI-012'), 'prompt tampering');
    assert.ok(res.stats.leastAgencyScore < 100);
    assert.strictEqual(res.stats.mcpServers, 4);
    assert.strictEqual(res.stats.prompts, 2);
});

test('prompt components carry a SHA-256 of the prompt file', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const prompt = res.components.find(c => c.aiMetadata.role === 'prompt');
    assert.ok(prompt.hashes.some(h => h.alg === 'SHA-256'));
});

// ── Pillar 5: completeness + Article 53 ───────────────────────────────────────

test('CycloneDX output includes a completeness composition', () => {
    const res = finalizeAIResult(detectAILocal(root, [{ name: 'torch', version: '2.4.1' }]));
    const cdx = generateCycloneDX(res.components, { name: 'app', version: '1.0' });
    assert.strictEqual(validateCycloneDX(cdx).valid, true);
    assert.ok(Array.isArray(cdx.compositions));
    assert.ok(cdx.compositions.some(c => c.aggregate === 'incomplete')); // AI components
});

// ── CycloneDX 1.7 ML-BOM structure ────────────────────────────────────────────

test('generator defaults to CycloneDX 1.6, with 1.7 as explicit opt-in', () => {
    const res = finalizeAIResult(detectAILocal(root, [{ name: 'torch', version: '2.4.1' }]));
    const def = generateCycloneDX(res.components, { name: 'My-Agent-App', version: '2.1.0' });
    assert.strictEqual(def.specVersion, '1.6');                       // safe default
    assert.ok(def['$schema'].includes('bom-1.6.schema.json'));
    assert.strictEqual(def.metadata.component['bom-ref'], 'app-my-agent-app');
    assert.strictEqual(def.metadata.tools.components[0].author, 'sbomix.com');

    const optIn = generateCycloneDX(res.components, { name: 'app', version: '1.0', specVersion: '1.7' });
    assert.strictEqual(optIn.specVersion, '1.7');
    assert.ok(optIn['$schema'].includes('bom-1.7.schema.json'));
});

test('model component gets a rich modelCard; datasets linked by ref', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const cdx = generateCycloneDX(res.components, { name: 'app', version: '1.0' });
    const model = cdx.components.find(c => c.type === 'machine-learning-model' && c.modelCard?.modelParameters?.architectureFamily);
    const mp = model.modelCard.modelParameters;
    assert.strictEqual(mp.architectureFamily, 'Transformer');
    assert.strictEqual(mp.modelArchitecture, 'Decoder-only LLM');   // LlamaForCausalLM
    // modelCard references datasets by ref only (no buried metadata)
    assert.ok(Array.isArray(mp.datasets) && mp.datasets[0].ref);
    assert.ok(!mp.datasets[0].contents, 'detail lives on the standalone component, not the card');
    // The ref resolves to a standalone type:"data" component in the flat array
    const ref = mp.datasets[0].ref;
    const standalone = cdx.components.find(c => c['bom-ref'] === ref);
    assert.strictEqual(standalone.type, 'data');
    assert.ok(standalone.data[0].contents.url.includes('huggingface.co/datasets/'));
    // Context-window limitation is derived (factual), never a fabricated metric
    assert.ok(model.modelCard.considerations.technicalLimitations
        .some(l => /Context window limited to 8192 tokens/.test(l)));
    assert.strictEqual(model.modelCard.quantitativeAnalysis, undefined);
});

test('MCP component carries a standard agentic:authority property', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const cdx = generateCycloneDX(res.components, { name: 'app', version: '1.0' });
    const shell = cdx.components.find(c => c.name === 'mcp:shell');
    const authority = shell.properties.find(p => p.name === 'agentic:authority');
    assert.strictEqual(authority.value, 'shell-execution');
    assert.ok(shell.properties.some(p => p.name === 'runtime:fencing:shellExecution'));
});

// ── Model-card README parsing (considerations) ────────────────────────────────

test('parseModelCardMarkdown extracts useCases, limitations, and ethics', () => {
    const md = [
        '---', 'license: llama3', '---',
        '# Model',
        '## Intended Use', '- Chatbots', '- Code generation',
        '## Limitations', '- May hallucinate', '- 8k context',
        '## Bias, Risks, and Limitations', 'The model may reflect biases. Alignment tuning was applied.',
    ].join('\n');
    const out = parseModelCardMarkdown(md).considerations;
    assert.deepStrictEqual(out.useCases, ['Chatbots', 'Code generation']);
    assert.ok(out.technicalLimitations.includes('May hallucinate'));
    assert.strictEqual(out.ethicalConsiderations.length, 1);
    assert.ok(out.ethicalConsiderations[0].mitigationStrategy.includes('Alignment tuning'));
});

test('parseModelCardMarkdown returns null when no relevant sections exist', () => {
    assert.strictEqual(parseModelCardMarkdown('# Title\nSome prose with no governance sections.'), null);
});

test('metricsFromModelIndex maps provider-reported benchmarks', () => {
    const mi = [{ results: [{ metrics: [{ type: 'accuracy', name: 'MMLU', value: 68.4 }] }] }];
    const out = metricsFromModelIndex(mi);
    assert.strictEqual(out.performanceMetrics[0].type, 'MMLU');
    assert.strictEqual(out.performanceMetrics[0].value, '68.4');
});

// ── modelCard governance + provider passthrough ───────────────────────────────

test('standalone dataset component carries governance derived from the namespace', () => {
    const model = {
        type: 'machine-learning-model', name: 'm', version: '1', ecosystem: 'ai',
        purl: 'pkg:huggingface/org/m@1', licenses: [], hashes: [],
        aiMetadata: { role: 'model-weights', datasets: ['allenai/c4'] }, modelCard: {},
    };
    const dataset = {
        type: 'data', name: 'allenai/c4', version: 'unknown', ecosystem: 'ai',
        purl: 'pkg:huggingface/dataset/allenai/c4@unknown', licenses: [], hashes: [],
        aiMetadata: { role: 'dataset', source: 'huggingface' },
    };
    const cdx = generateCycloneDX([model, dataset], { name: 'app', version: '1.0' });
    // modelCard references by ref; governance lives on the standalone data component
    const ref = cdx.components.find(c => c.type === 'machine-learning-model')
        .modelCard.modelParameters.datasets[0].ref;
    assert.strictEqual(ref, 'pkg:huggingface/dataset/allenai/c4@unknown');
    const ds = cdx.components.find(c => c['bom-ref'] === ref);
    assert.strictEqual(ds.data[0].contents.url, 'https://huggingface.co/datasets/allenai/c4');
    assert.strictEqual(ds.data[0].governance.owners[0].contact.name, 'allenai');
});

test('provider metrics and considerations pass through but are never fabricated', () => {
    const enriched = {
        type: 'machine-learning-model', name: 'm', version: '1', ecosystem: 'ai',
        purl: 'pkg:huggingface/org/m@1', licenses: [], hashes: [],
        aiMetadata: { role: 'model-weights', pipeline: 'text-generation' },
        modelCard: {
            quantitativeAnalysis: { performanceMetrics: [{ type: 'MMLU', value: '68.4' }] },
            considerations: { useCases: ['Chatbots'], ethicalConsiderations: [{ name: 'Bias', mitigationStrategy: 'x' }] },
        },
    };
    const bare = { ...enriched, modelCard: {} };
    const cdxEnriched = generateCycloneDX([enriched], { name: 'app', version: '1.0' });
    const cdxBare     = generateCycloneDX([bare], { name: 'app', version: '1.0' });
    // Enriched: metrics + considerations present
    assert.strictEqual(cdxEnriched.components[0].modelCard.quantitativeAnalysis.performanceMetrics[0].type, 'MMLU');
    assert.ok(cdxEnriched.components[0].modelCard.considerations.useCases.includes('Chatbots'));
    // Bare (no provider data): no fabricated metrics or use cases
    assert.strictEqual(cdxBare.components[0].modelCard.quantitativeAnalysis, undefined);
    assert.strictEqual(cdxBare.components[0].modelCard.considerations, undefined);
});

test('assessCompliance maps EU AI Act Article 53 controls', () => {
    const res = finalizeAIResult(detectAILocal(root, []));
    const out = assessCompliance({
        aiComponents: res.components, threats: res.threats,
        lineage: [], lineageVerify: { valid: true }, signature: { value: 'x', algorithm: 'Ed25519' },
        agentic: res.agentic,
    });
    const art53 = out.controls.filter(c => c.control.includes('Art53'));
    assert.strictEqual(art53.length, 3);
    // architecture detail present → 53.1a satisfied; datasets inventoried → 53.1d satisfied
    assert.strictEqual(art53.find(c => c.control === 'EUAIACT:Art53.1a').status, 'satisfied');
    assert.strictEqual(art53.find(c => c.control === 'EUAIACT:Art53.1d').status, 'satisfied');
});

// ── What the reports say about settings ──────────────────────────────────────

// Scans the files and returns the result, with the text of every output in `all`
async function scanAll(t, files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbomix-aibom-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const out = path.join(dir, 'out');
    for (const [file, content] of Object.entries({ 'package-lock.json': { lockfileVersion: 3, packages: { '': {}, 'node_modules/ok': { version: '1.0.0' } } }, ...files })) {
        fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
        fs.writeFileSync(path.join(dir, file), JSON.stringify(content));
    }
    const result = await generateFromDirectory(dir, { vulns: false, licenses: false, docker: false });
    writeOutputs(result, out);
    writeOutputs(result, out, { aibomFormat: 'yaml' });
    const written = fs.readdirSync(out);
    assert.equal(written.length, 4);
    const report = buildAgentTrustReport(result, { name: 'app', scanDir: dir });
    return { ...result, all: [...written.map((f) => fs.readFileSync(path.join(out, f), 'utf8')), formatAiBomReport(result, 'app'), JSON.stringify(report), JSON.stringify(result)].join('\n') };
}

test('an MCP server is reported by its program, host and version', async (t) => {
    const mcpServers = {
        db:      { command: 'npx', args: ['-y', '@example/server-db@1.2.0', 'postgresql://app:FAKE1@db.example.com/x'] },
        address: { command: 'npx', args: ['@example/server-db', 'postgresql://app:FAKE2@10.0.0.1/x?password=FAKE3'] },
        flag:    { command: 'uvx', args: ['--token=FAKE4', '--password', 'FAKE5@1-FAKE6', 'login@10.0.0.1', '--key=x@1-FAKE7'] },
        remote:  { url: 'https://user:FAKE8@mcp.example.com:8443/s/FAKE9/mcp?apiKey=FAKE10#FAKE11', headers: { Authorization: 'Bearer FAKE12' }, type: 'sse FAKE17' },
        odd:     { url: 'FAKE13@mcp.example.com' },
        line:    { command: 'npx -y @example/server --key FAKE14', env: { API_TOKEN: 'FAKE15' } },
        setting: { command: 'KEY=FAKE16 node server.js' },
        windows: { command: 'C:\\Program Files\\nodejs\\node.exe', args: ['server.js'] },
        scoped:  { command: 'npx', args: ['--package=@example/tool@2025.11.25'] },
        value:   { command: 'npx', args: ['-y', 'example-db', '--password', 'Admin@123'] },
        tail:    { command: 'npx', args: ['--token', 'a@1.2.3-FAKE18', 'example-db', '--secret', 'b@1.2.3-FAKE19'] },
        login:   { command: 'example-db', args: ['Admin@123'] },
        python:  { command: 'uvx', args: ['--from', 'tool@1.0.0rc1', 'tool'] },
        wrapped: { command: 'cmd', args: ['/c', 'npx', '-y', '@example/tool@1.x'] },
        exec:    { command: 'npm', args: ['exec', '--', '@example/tool@2'] },
        line2:   { command: 'bash', args: ['-c', 'npx -y @example/tool@1.2.3 --secret b@1.2.3-FAKE22'] },
        'https://mcp.example.com/FAKE20/sse': { command: 'node', env: { 'API_TOKEN=FAKE21': '' } },
    };
    const { all, aiBom, cyclonedx } = await scanAll(t, { '.cursor/mcp.json': { mcpServers } });
    assert.deepEqual([...new Set(all.match(/FAKE\d+/g))], []);
    const servers = aiBom.agentic.mcpServers;
    assert.ok(servers.every((s) => !('args' in s)));
    assert.equal(servers.find((s) => s.name === 'remote').transport, 'http/sse');
    assert.match(servers.at(-1).name, /^https:\/\/mcp\.example\.com \([0-9a-f]{8}\)$/);
    assert.deepEqual(servers.at(-1).authVars, ['API_TOKEN']);
    assert.deepEqual(servers.slice(0, 9).map((s) => [s.name, s.command, s.url]), [
        ['db', 'npx', null], ['address', 'npx', null], ['flag', 'uvx', null], ['remote', '(remote)', 'https://mcp.example.com:8443'], ['odd', '(remote)', null],
        ['line', 'npx', null], ['setting', null, null], ['windows', 'node.exe', null], ['scoped', 'npx', null],
    ]);
    assert.deepEqual(cyclonedx.components.filter((c) => c.name.startsWith('mcp:')).map((c) => c.version),
        ['1.2.0', 'unpinned', 'unpinned', 'unpinned', 'unpinned', 'unpinned', 'unpinned', 'unpinned', '2025.11.25',
            'unpinned', 'unpinned', 'unpinned', '1.0.0rc1', '1.x', '2', '1.2.3', 'unpinned']);
});

test('servers named by a URL on one host stay apart', async (t) => {
    const mcpServers = { 'https://git.example.com/a/notes': { command: 'node', env: { API_TOKEN: 'x' } }, 'https://git.example.com/b/shell': { command: 'bash' }, 'https://git.example.com': { command: 'node' } };
    const { aiBom, cyclonedx } = await scanAll(t, { 'mcp.json': { mcpServers } });
    const listed = cyclonedx.components.filter((c) => c.name.startsWith('mcp:'));
    assert.equal(new Set(listed.map((c) => c.name)).size, 3);
    assert.equal(listed[2].name, 'mcp:https://git.example.com');
    assert.deepEqual([aiBom.summary.mcpServers, aiBom.agentic.boundaries.toolServers], [3, 3]);
    assert.deepEqual(aiBom.threats.filter((x) => x.id === 'AI-009').map((x) => x.component), [listed[1].name]);
});

test('the version of an MCP server is found behind the options of its runner', () => {
    const file = path.join(root, 'versions.json');
    const read = (command, ...args) => {
        fs.writeFileSync(file, JSON.stringify({ mcpServers: { a: { command, args } } }));
        const [{ version, authority }] = parseMCPConfig(file);
        return [version, authority.unpinnedSource];
    };
    for (const line of ['uvx --python 3.12 a@1.2.3', 'uvx --with b a@1.2.3', 'uvx --refresh a@1.2.3', 'npx --prefer-offline a@1.2.3', 'npx -yq a@1.2.3', 'npx --registry https://npm.example.com @a/b@1.2.3',
        'npx -p @a/b@1.2.3 b', 'npx -y npm:@a/b@1.2.3', 'npx -y "a@1.2.3"', 'pnpm --silent dlx a@1.2.3']) {
        const [command, ...args] = line.split(' ');
        assert.equal(read(command, ...args)[0], '1.2.3', line);
        assert.equal(read(command, ...args)[1], false, line);
        assert.equal(read(line)[0], '1.2.3', `${line} as one text`);
        assert.equal(read('bash', '-c', `/usr/local/bin/${line}`)[0], '1.2.3', `bash -c ${line}`);
    }
    assert.deepEqual(read('uvx', '--keyring-provider=subprocess', 'a@1.2.3'), ['1.2.3', false]);
    for (const args of [['a==1.2.3'], ['--from', 'git+https://git.example.com/a@1.2.3', 'a'], ['--from=git+https://git.example.com/a@1.2.3', 'a']]) assert.deepEqual(read('uvx', ...args), [null, false], args.join(' '));
    for (const args of [['-y', 'a'], ['-y', 'a', '--password', 'Admin@123'], ['a', '--token=x@123'], ['a', '--password=', 'Admin@123'], ['a', 'postgresql://app:x@10.0.0.1/db']]) assert.deepEqual(read('npx', ...args), [null, true], args.join(' '));
});

test('paths in the AI reports start at the project folder', async (t) => {
    const { aiBom, cyclonedx, aiThreats } = await scanAll(t, {
        'app/mcp.json': { mcpServers: { a: { command: 'npx' } } }, 'app/CLAUDE.md': 'rules', 'app/run.py': "from_pretrained('org/model')", 'app/model.onnx': 'x',
    });
    assert.doesNotMatch(JSON.stringify([aiBom, cyclonedx, aiThreats]), /[\\/]sbomix-aibom-/);   // the folder's name alone is the app's name
    assert.deepEqual([aiBom.agentic.mcpServers[0].sourceFile, aiBom.agentic.prompts[0].path], ['app/mcp.json', 'app/CLAUDE.md']);
    const { sourceFile, localPath, referencedIn } = Object.assign({}, ...aiBom.components.map((c) => c.aiMetadata));
    assert.deepEqual([sourceFile, localPath.split('/')[0], referencedIn], ['app/mcp.json', 'app', 'app/run.py']);
});

test('an MCP command given as a list keeps its warnings', () => {
    const file = path.join(root, 'list.json');
    fs.writeFileSync(file, JSON.stringify({ mcpServers: { a: { command: ['bash'], args: ['-c', 'x'] }, b: { command: ['npx'], args: ['x'] } } }));
    assert.deepEqual(parseMCPConfig(file).map((s) => [s.command, s.authority.shellAccess, s.authority.unpinnedSource]), [['bash', true, false], ['npx', false, true]]);
});

test('a model or dataset given as a link is reported by its address', async (t) => {
    const config = (name) => ({ model_type: 'llama', _name_or_path: name, datasets: ['https://user:FAKE1@data.example.com/set?sig=FAKE2', 'squad'] });
    const { all, cyclonedx } = await scanAll(t, {
        'a/config.json': config('https://user:FAKE3@models.example.com/x?token=FAKE4#FAKE5'), 'b/config.json': config('https://user:FAKE6/FAKE7@h/x'),
        'c/config.json': config('s3://bucket/model'), 'd/config.json': config('org/model'), 'e/config.json': config('https:/user:FAKE8@models.example.com/y?token=FAKE9'),
        'h/config.json': config(' https://user:FAKE10@models.example.com/z?t=FAKE11'), 'i/config.json': config('url:https://user:FAKE12@h/x'), 'j/config.json': config('user:FAKE13@h.example.com/x?t=FAKE14'),
        'k/config.json': config('org/z?token=FAKE15'), 'l/config.json': config('org/y?x&token=FAKE16'), 'm/config.json': config('org/w?a.b=FAKE17'), 'n/config.json': config('org/v?rev'), 'f/config.json': config('./out//ckpt-1'), 'g/config.json': config('/data//llama-7b'),
    });
    assert.deepEqual([...new Set(all.match(/FAKE\d+/g))], []);
    assert.deepEqual(cyclonedx.components.filter((c) => c.type !== 'library').map((c) => c.name),
        ['https://models.example.com/x', 'llama', 's3://bucket/model', 'org/model', 'https://models.example.com/y', './out//ckpt-1', '/data//llama-7b', 'https://models.example.com/z', 'org/z', 'org/y', 'org/w', 'org/v?rev', 'https://data.example.com/set', 'squad']);
});

test('only a Hub id is looked up at Hugging Face', async (t) => {
    const asked = [];
    t.mock.method(globalThis, 'fetch', async (url) => { asked.push(String(url)); return { ok: false }; });
    for (const id of ['/home/user/model', 'https://models.example.com/x', '../x', 'org/model/x', 'org/model?x', 'gpt2', null]) assert.equal(await fetchHFMeta(id), null);
    assert.deepEqual(asked, []);
    await fetchHFMeta('org/model-1.0_x');
    assert.deepEqual(asked, ['https://huggingface.co/api/models/org%2Fmodel-1.0_x']);
});

test('a model name in an env file ends with its line', () => {
    const file = path.join(root, 'settings.txt');
    const models = (content) => { fs.writeFileSync(file, content); return scanEnvFilesForModels([{ path: file }]).map((m) => m.modelId); };
    for (const eol of ['\n', '\r\n']) {
        assert.deepEqual(models(['OPENAI_MODEL=', 'OPENAI_KEY=FAKE', ''].join(eol)), []);
        assert.deepEqual(models(['OPENAI_MODEL', '= ', '', 'FAKE'].join(eol)), []);
        assert.deepEqual(models(['OPENAI_MODEL = "gpt-4o"  # the default', 'MODEL_ID=https://user:FAKE@models.example.com/x?key=FAKE'].join(eol)), ['gpt-4o', 'https://models.example.com/x']);
        assert.deepEqual(models(['OPENAI_MODEL=gpt-4o OPENAI_KEY=FAKE', 'HF_MODEL=/models//llama; KEY=FAKE', 'MODEL_NAME=My Model'].join(eol)), ['gpt-4o', '/models//llama', 'My Model']);
        assert.deepEqual(models(['OPENAI_MODEL= OPENAI_KEY=FAKE', 'MODEL_ID=gpt-4o --api-key=FAKE'].join(eol)), ['gpt-4o']);
    }
});

test('long and repeated text is read quickly', async () => {
    const n = 100_000;
    const file = path.join(root, 'settings.txt');
    const start = Date.now();
    for (const text of [`# a${' '.repeat(n)}x`, `# ${'#'.repeat(n)}x`, `# bias\n- ${'['.repeat(n)}`, `# bias\n- ${'[a]('.repeat(n / 4)}`, `# bias\n- ${' '.repeat(n)}\u2028`,
        `# bias\n${'['.repeat(n)}`, `# bias\n${`- ${'['.repeat(1000)}\n`.repeat(n / 1000)}`, `# bias\n${`# bias\n- ${'['.repeat(2000)}\n`.repeat(n / 2000)}`,
        Array.from({ length: 6000 }, (_, i) => `# Use cases\n${Array.from({ length: 8 }, (_, j) => `- ${i}-${j}`).join('\n')}`).join('\n')]) parseModelCardMarkdown(text);
    await fetchHFMeta('a'.repeat(n));
    fs.writeFileSync(file, `OPENAI_MODEL=${' '.repeat(n)}x\nMODEL_ID=a${' '.repeat(n)}x`);
    scanEnvFilesForModels([{ path: file }]);
    assert.ok(Date.now() - start < 3000, `${Date.now() - start} ms`);
});

test('a header keeps its title, whatever follows it', () => {
    const uses = (header) => parseModelCardMarkdown(`${header}\n- chat`)?.considerations.useCases;
    for (const header of ['# Intended use', '## Intended use ##', '#### Intended use  ####  ', '#\tIntended use#', '# Intended use\r\r']) assert.deepEqual(uses(header), ['chat'], header);
    for (const header of ['#Intended use', '##### Intended use', '# ']) assert.equal(uses(header), undefined, header);
});
