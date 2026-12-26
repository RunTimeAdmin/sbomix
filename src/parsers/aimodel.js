'use strict';

/**
 * AI artifact detection.
 *
 * Scans a project directory for evidence of AI/ML components:
 *   - HuggingFace config.json  (local model weights)
 *   - GGUF / GGML files        (quantized local models)
 *   - ONNX files               (exported inference models)
 *   - PyTorch .pt/.bin files   (unsafe pickle format — threat flag)
 *   - SafeTensors files        (safe weights format)
 *   - Training artifacts       (training_args.bin, hyperparameters.json)
 *   - Python source files      (scanned for from_pretrained() model IDs)
 *   - .env files               (scanned for MODEL_ID / provider env vars)
 */

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');
const { text, names, linkAddress } = require('../component');

// Default ceiling for full-file weight hashing. Files above this are recorded
// with size only (hashing a multi-GB checkpoint would dominate scan time).
const DEFAULT_MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB

const HF_CONFIG_SIGNALS = new Set([
    '_name_or_path', 'model_type', 'architectures',
    'transformers_version', 'pretrained_config_type',
]);

const SKIP_DIRS = new Set([
    'node_modules', '.git', 'vendor', 'dist', 'build',
    '__pycache__', '.venv', 'venv', '.tox', 'target', '.cache',
]);

// Python packages that signal AI usage — keyed by pip package name (lowercase)
const AI_PYTHON_PACKAGES = {
    __proto__: null,   // "constructor" is a package too
    // Core frameworks
    'torch':                  { role: 'framework',    label: 'PyTorch'                    },
    'torchvision':            { role: 'framework',    label: 'PyTorch'                    },
    'torchaudio':             { role: 'framework',    label: 'PyTorch'                    },
    'tensorflow':             { role: 'framework',    label: 'TensorFlow'                 },
    'tf-keras':               { role: 'framework',    label: 'TensorFlow'                 },
    'keras':                  { role: 'framework',    label: 'Keras'                      },
    'jax':                    { role: 'framework',    label: 'JAX'                        },
    'flax':                   { role: 'framework',    label: 'JAX'                        },
    // HuggingFace ecosystem
    'transformers':           { role: 'framework',    label: 'HuggingFace Transformers'   },
    'diffusers':              { role: 'framework',    label: 'HuggingFace Diffusers'      },
    'datasets':               { role: 'framework',    label: 'HuggingFace Datasets'       },
    'tokenizers':             { role: 'framework',    label: 'HuggingFace Tokenizers'     },
    'accelerate':             { role: 'framework',    label: 'HuggingFace Accelerate'     },
    'peft':                   { role: 'training',     label: 'HuggingFace PEFT'           },
    'trl':                    { role: 'training',     label: 'HuggingFace TRL'            },
    'sentence-transformers':  { role: 'framework',    label: 'Sentence Transformers'      },
    // Local inference runtimes
    'llama-cpp-python':       { role: 'runtime',      label: 'llama.cpp'                  },
    'ctransformers':          { role: 'runtime',      label: 'CTransformers'              },
    'ollama':                 { role: 'runtime',      label: 'Ollama'                     },
    'vllm':                   { role: 'runtime',      label: 'vLLM'                       },
    'lmdeploy':               { role: 'runtime',      label: 'LMDeploy'                   },
    'text-generation-inference': { role: 'runtime',   label: 'HuggingFace TGI'            },
    // ONNX
    'onnxruntime':            { role: 'runtime',      label: 'ONNX Runtime'               },
    'onnxruntime-gpu':        { role: 'runtime',      label: 'ONNX Runtime GPU'           },
    'optimum':                { role: 'runtime',      label: 'HuggingFace Optimum'        },
    // External AI API SDKs
    'openai':                 { role: 'api-sdk', label: 'OpenAI',      provider: 'openai'     },
    'anthropic':              { role: 'api-sdk', label: 'Anthropic',   provider: 'anthropic'  },
    'google-generativeai':    { role: 'api-sdk', label: 'Google Gemini', provider: 'google'   },
    'cohere':                 { role: 'api-sdk', label: 'Cohere',      provider: 'cohere'     },
    'mistralai':              { role: 'api-sdk', label: 'Mistral AI',  provider: 'mistral'    },
    'together':               { role: 'api-sdk', label: 'Together AI', provider: 'together'   },
    'groq':                   { role: 'api-sdk', label: 'Groq',        provider: 'groq'       },
    'boto3':                  { role: 'api-sdk', label: 'AWS Bedrock', provider: 'aws'        },
    // Orchestration & RAG
    'langchain':              { role: 'orchestration', label: 'LangChain'                 },
    'langchain-openai':       { role: 'orchestration', label: 'LangChain'                 },
    'langchain-anthropic':    { role: 'orchestration', label: 'LangChain'                 },
    'langchain-community':    { role: 'orchestration', label: 'LangChain'                 },
    'llama-index':            { role: 'orchestration', label: 'LlamaIndex'                },
    'llama_index':            { role: 'orchestration', label: 'LlamaIndex'                },
    'haystack-ai':            { role: 'orchestration', label: 'Haystack'                  },
    'autogen':                { role: 'orchestration', label: 'AutoGen'                   },
    'crewai':                 { role: 'orchestration', label: 'CrewAI'                    },
    // Quantization / fine-tuning
    'bitsandbytes':           { role: 'training', label: 'BitsAndBytes'                   },
    'auto-gptq':              { role: 'training', label: 'AutoGPTQ'                       },
    'autoawq':                { role: 'training', label: 'AutoAWQ'                        },
    'deepspeed':              { role: 'training', label: 'DeepSpeed'                      },
    'pytorch-lightning':      { role: 'training', label: 'PyTorch Lightning'              },
    // MLOps / experiment tracking
    'wandb':                  { role: 'mlops', label: 'Weights & Biases'                  },
    'mlflow':                 { role: 'mlops', label: 'MLflow'                            },
    'neptune-client':         { role: 'mlops', label: 'Neptune'                           },
    // Vector stores
    'chromadb':               { role: 'vector-store', label: 'Chroma'                    },
    'pinecone-client':        { role: 'vector-store', label: 'Pinecone'                  },
    'weaviate-client':        { role: 'vector-store', label: 'Weaviate'                  },
    'qdrant-client':          { role: 'vector-store', label: 'Qdrant'                    },
    'faiss-cpu':              { role: 'vector-store', label: 'FAISS'                      },
    'faiss-gpu':              { role: 'vector-store', label: 'FAISS'                      },
};

// Patterns to extract HF model IDs from Python source
const MODEL_ID_REGEXPS = [
    /from_pretrained\(\s*["']([a-zA-Z0-9][\w\-.]*\/[\w\-.]+)["']/g,
    /pipeline\(\s*["'][^"']+["']\s*,\s*model\s*=\s*["']([a-zA-Z0-9][\w\-.]*\/[\w\-.]+)["']/g,
    /model\s*=\s*["']([a-zA-Z0-9][\w\-.]*\/[\w\-.]+)["']/g,
    /snapshot_download\(\s*["']([a-zA-Z0-9][\w\-.]*\/[\w\-.]+)["']/g,
    /hf_hub_download\(\s*["']([a-zA-Z0-9][\w\-.]*\/[\w\-.]+)["']/g,
    // Common proprietary model name patterns (no slash)
    /model\s*=\s*["'](gpt-[\w.-]+|claude-[\w.-]+|gemini-[\w.-]+|mistral-[\w.-]+|command-[\w.-]+|llama[\w.-]+)["']/g,
];

// .env variable names that reveal which model is in use. The value ends with the line.
const ENV_MODEL_VARS = [
    { re: /^OPENAI_MODEL[ \t]*=[ \t]*(.+)$/m,          provider: 'openai'      },
    { re: /^ANTHROPIC_MODEL[ \t]*=[ \t]*(.+)$/m,        provider: 'anthropic'   },
    { re: /^GEMINI_MODEL[ \t]*=[ \t]*(.+)$/m,           provider: 'google'      },
    { re: /^MISTRAL_MODEL[ \t]*=[ \t]*(.+)$/m,          provider: 'mistral'     },
    { re: /^COHERE_MODEL[ \t]*=[ \t]*(.+)$/m,           provider: 'cohere'      },
    { re: /^(?:HF_MODEL|HUGGINGFACE_MODEL)[ \t]*=[ \t]*(.+)$/m, provider: 'huggingface' },
    { re: /^MODEL_(?:ID|NAME)[ \t]*=[ \t]*(.+)$/m,      provider: 'unknown'     },
    { re: /^BEDROCK_MODEL[ \t]*=[ \t]*(.+)$/m,          provider: 'aws'         },
];

/**
 * Walk `dir` and categorise AI-relevant files.
 * Returns structured buckets; each entry has at least { path }.
 */
function detectAIArtifacts(dir, { maxDepth = 4 } = {}) {
    const out = {
        hfConfigs:         [],
        ggufFiles:         [],
        onnxFiles:         [],
        safetensors:       [],
        pytorchBins:       [],
        trainingArtifacts: [],
        pythonFiles:       [],
        envFiles:          [],
    };

    function walk(cur, depth) {
        if (depth > maxDepth) return;
        let entries;
        try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { return; }

        for (const e of entries) {
            // Symlinks can point outside the repo (a linked .env, config.json or weight file).
            if (e.isSymbolicLink()) continue;
            if (e.isDirectory()) {
                if (!SKIP_DIRS.has(e.name)) walk(path.join(cur, e.name), depth + 1);
                continue;
            }
            const full = path.join(cur, e.name);
            const lo   = e.name.toLowerCase();

            if (lo === 'config.json')                    out.hfConfigs.push({ path: full, dir: cur });
            else if (lo.endsWith('.gguf') || lo.endsWith('.ggml'))  out.ggufFiles.push({ path: full });
            else if (lo.endsWith('.onnx'))               out.onnxFiles.push({ path: full });
            else if (lo.endsWith('.safetensors'))        out.safetensors.push({ path: full });
            else if ((lo.endsWith('.pt') || lo.endsWith('.pth') || lo === 'pytorch_model.bin')
                      && !lo.includes('optimizer'))       out.pytorchBins.push({ path: full });
            else if (lo === 'training_args.bin' || lo === 'hyperparameters.json'
                      || lo.startsWith('trainer_state')) out.trainingArtifacts.push({ path: full });
            else if (lo.endsWith('.py') && depth <= 3)  out.pythonFiles.push({ path: full });
            else if (lo === '.env' || lo === '.env.local' || lo === '.env.example') out.envFiles.push({ path: full });
        }
    }

    walk(dir, 0);
    return out;
}

const number = (value) => (Number.isFinite(value) ? value : null);

/**
 * Parse a HuggingFace config.json.
 * Returns null if the file doesn't look like an HF model config.
 */
function parseHFConfig(filePath) {
    try {
        const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        if (!Object.keys(raw).some(k => HF_CONFIG_SIGNALS.has(k))) return null;
        return {
            modelId:             linkAddress(text(raw._name_or_path)),
            modelType:           text(raw.model_type),
            architectures:       names(raw.architectures),
            transformersVersion: text(raw.transformers_version),
            torchDtype:          text(raw.torch_dtype),
            datasets:            names(raw.datasets).map(linkAddress).filter(Boolean),
            // Pillar 1: architecture & parameters
            precision:           text(raw.torch_dtype)
                                    || (number(raw.quantization_config?.bits) ? `${raw.quantization_config.bits}-bit` : null),
            quantization:        text(raw.quantization_config?.quant_method)
                                    || (raw.quantization_config ? 'quantized' : null),
            hiddenSize:          number(raw.hidden_size) || null,
            numLayers:           number(raw.num_hidden_layers) || number(raw.n_layer) || null,
            numAttentionHeads:   number(raw.num_attention_heads) || number(raw.n_head) || null,
            vocabSize:           number(raw.vocab_size) || null,
            contextLength:       number(raw.max_position_embeddings) || number(raw.n_positions) || null,
            paramCountEstimate:  estimateParams(raw),
        };
    } catch { return null; }
}

// Rough parameter-count estimate from transformer config dimensions, when the
// model card doesn't state it. Order-of-magnitude only; labeled as estimate.
function estimateParams(cfg) {
    const h = number(cfg.hidden_size), l = number(cfg.num_hidden_layers) || number(cfg.n_layer), v = number(cfg.vocab_size);
    if (!h || !l) return null;
    // ~ embeddings + per-layer (attention 4·h² + MLP ~8·h²) ≈ 12·l·h² + 2·v·h
    const est = 12 * l * h * h + 2 * (v || 0) * h;
    return est > 0 ? est : null;
}

/**
 * Compute the SHA-256 of a weight file by streaming it in chunks (memory-safe).
 * Returns { alg, content, sizeBytes } or { skipped, sizeBytes } when over the cap.
 *
 * This is the integrity anchor for Pillar 1 — the exact hash that lets a verifier
 * confirm the deployed weights are the ones the AI BOM was generated from.
 */
function hashWeightFile(filePath, maxBytes = DEFAULT_MAX_HASH_BYTES) {
    let size;
    try { size = fs.statSync(filePath).size; } catch { return null; }
    if (size > maxBytes) return { skipped: true, reason: 'over-size-cap', sizeBytes: size };

    try {
        const fd  = fs.openSync(filePath, 'r');
        const h   = crypto.createHash('sha256');
        const buf = Buffer.allocUnsafe(1 << 20); // 1 MB chunks
        let n;
        try {
            while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
        } finally { fs.closeSync(fd); }
        return { alg: 'SHA-256', content: h.digest('hex'), sizeBytes: size };
    } catch { return null; }
}

/**
 * Read first 24 bytes of a GGUF file to confirm format and extract version.
 */
function parseGGUFHeader(filePath) {
    try {
        const fd  = fs.openSync(filePath, 'r');
        const buf = Buffer.alloc(24);
        const n   = fs.readSync(fd, buf, 0, 24, 0);
        fs.closeSync(fd);
        if (n < 8 || buf.toString('ascii', 0, 4) !== 'GGUF') return null;
        return {
            version:       buf.readUInt32LE(4),
            fileSizeBytes: fs.statSync(filePath).size,
        };
    } catch { return null; }
}

// Bounds keep the source scan fast on large repos: source files holding model
// refs are small; generated/vendored blobs are not worth reading.
const MAX_PY_FILES = 2000;
const MAX_PY_BYTES = 512 * 1024;   // 512 KB per file

// Reused across files to avoid per-file allocation in large repos.
const _scanBuf = Buffer.allocUnsafe(MAX_PY_BYTES);

/**
 * Scan Python source files for model ID strings.
 * Returns [{ modelId, sourceFile }] — deduplicated by modelId.
 *
 * Reads at most MAX_PY_BYTES per file with a single open/read/close (no separate
 * stat syscall) into a shared buffer — keeps the local scan fast on big repos.
 */
function scanPythonFilesForModelIds(pythonFiles) {
    const found = new Map();
    const files = pythonFiles.length > MAX_PY_FILES ? pythonFiles.slice(0, MAX_PY_FILES) : pythonFiles;
    for (const { path: fp } of files) {
        let src;
        try {
            const fd = fs.openSync(fp, 'r');
            try {
                const n = fs.readSync(fd, _scanBuf, 0, MAX_PY_BYTES, 0);
                src = _scanBuf.toString('utf8', 0, n);
            } finally {
                fs.closeSync(fd);
            }
        } catch { continue; }
        for (const re of MODEL_ID_REGEXPS) {
            re.lastIndex = 0;
            let m;
            while ((m = re.exec(src)) !== null) {
                const id = m[1].trim();
                if (id && !found.has(id)) found.set(id, fp);
            }
        }
    }
    return [...found.entries()].map(([modelId, sourceFile]) => ({ modelId, sourceFile }));
}

/**
 * Scan .env files for model name variables.
 * Returns [{ modelId, provider, sourceFile }].
 */
function scanEnvFilesForModels(envFiles) {
    const out = [];
    for (const { path: fp } of envFiles) {
        let src;
        try { src = fs.readFileSync(fp, 'utf8'); } catch { continue; }
        for (const { re, provider } of ENV_MODEL_VARS) {
            const m = re.exec(src);
            if (m) {
                const modelId = linkAddress(m[1].slice(0, 300).split(/[#;]|(?:^|\s)[\w-]+\s*=/)[0].replace(/^["'\s]+|["'\s]+$/g, ''));
                if (modelId) out.push({ modelId, provider, sourceFile: fp });
            }
        }
    }
    return out;
}

module.exports = {
    detectAIArtifacts,
    parseHFConfig,
    parseGGUFHeader,
    hashWeightFile,
    scanPythonFilesForModelIds,
    scanEnvFilesForModels,
    AI_PYTHON_PACKAGES,
};
