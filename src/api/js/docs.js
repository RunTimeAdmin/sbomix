/* global SwaggerUIBundle -- defined by swagger-ui-bundle.js, loaded just before this file */
const spec = {
  openapi: "3.0.3",
  info: {
    title: "SBOMix API",
    version: "0.3.0",
    description: `**SBOMix** is a lockfile-first SBOM and AI-BOM platform supporting 14 package ecosystems. This API lets you ingest SBOMs, query vulnerabilities, search CVE exposure across your org, and manage API keys. AI Bill of Materials data — model weights, datasets, agentic MCP context, and hash-chained lineage — is embedded in the CycloneDX output and returned as a separate \`aibom\` field on ingest.

**Base URL:** \`https://api.sbomix.com\`

**Authentication:** All \`/api/v1/*\` endpoints (except \`/api/v1/register\`) require a Bearer token:
\`\`\`
Authorization: Bearer <your-api-key>
\`\`\`

**Scopes:**
| Scope | Access |
|---|---|
| \`sbom:ingest\` | POST /api/v1/ingest |
| \`sbom:read\` | GET endpoints — apps, search, report, vulns, components, diff |
| \`org:admin\` | All of the above + key management |

Get an API key at [api.sbomix.com/register](https://api.sbomix.com/register).

---

## Scan Modes

### Hosted Fast Scan (default)
The default mode when you call \`POST /api/v1/scan\`.

| Setting | Value |
|---|---|
| Timeout | 3 minutes |
| OSV enrichment | After ingest (async) |
| License enrichment | Disabled |
| AI enrichment | Local detection only |
| Max components | 10,000 |

Best for standard app repos and quick dashboard results.

### CLI / CI Scan (recommended for large or private repos)
Run SBOMix where the code already lives:

\`\`\`bash
npx sbomix owner/repo
\`\`\`

Use this path for:
- Monorepos or large lockfiles
- Private repositories (source never leaves your infrastructure)
- Full license and AI enrichment
- Scans that exceed the 3-minute hosted timeout

Results upload via \`POST /api/v1/ingest\` — the same endpoint the hosted scanner uses internally.`
  },
  servers: [{ url: "https://api.sbomix.com", description: "Production" }],
  components: {
    securitySchemes: {
      bearerAuth: { type: "http", scheme: "bearer", description: "API key from /register or dashboard Keys tab. Responses to a key-authenticated request carry `SBOMix-Key-Expires`: the key's expiry (ISO 8601, UTC) or `never`. An expired key gets 401 with `error` naming the date and `expired_at`." }
    },
    schemas: {
      App: {
        type: "object",
        properties: {
          id:                  { type: "string", format: "uuid" },
          name:                { type: "string", example: "acme/api" },
          repo_url:            { type: "string", nullable: true },
          sbom_count:          { type: "integer" },
          last_scanned:        { type: "string", format: "date-time", nullable: true },
          critical_count:      { type: "integer" },
          vulnerability_count: { type: "integer" },
          component_count:     { type: "integer" },
          quality_score:       { type: "number", nullable: true },
          ecosystems:          { type: "array", items: { type: "string" }, nullable: true }
        }
      },
      Vulnerability: {
        type: "object",
        properties: {
          osv_id:            { type: "string", example: "GHSA-jfh8-c2jp-hdp8" },
          cve_id:            { type: "string", example: "CVE-2021-44228", nullable: true },
          severity:          { type: "string", enum: ["CRITICAL","HIGH","MEDIUM","LOW"], nullable: true },
          cvss_score:        { type: "number", nullable: true },
          fixed_version:     { type: "string", nullable: true },
          title:             { type: "string", nullable: true },
          kev:               { type: "boolean", description: "True if on CISA Known Exploited Vulnerabilities list" },
          component:         { type: "string" },
          component_version: { type: "string" },
          ecosystem:         { type: "string" },
          purl:              { type: "string" }
        }
      },
      Component: {
        type: "object",
        properties: {
          name:       { type: "string" },
          version:    { type: "string" },
          ecosystem:  { type: "string" },
          purl:       { type: "string" },
          vuln_count: { type: "integer" },
          max_severity: { type: "string", nullable: true }
        }
      },
      ApiKey: {
        type: "object",
        properties: {
          id:           { type: "string", format: "uuid" },
          name:         { type: "string" },
          scopes:       { type: "array", items: { type: "string" } },
          created_at:   { type: "string", format: "date-time" },
          last_used_at: { type: "string", format: "date-time", nullable: true },
          expires_at:   { type: "string", format: "date-time", nullable: true, description: "null: the key never expires" }
        }
      },
      Error: {
        type: "object",
        properties: { error: { type: "string" } }
      },
      ScanJob: {
        type: "object",
        properties: {
          id:                 { type: "string", format: "uuid" },
          repo:               { type: "string", example: "psf/requests" },
          ref:                { type: "string", nullable: true },
          status:             { type: "string", enum: ["pending", "running", "done", "failed"] },
          error:              { type: "string", nullable: true },
          app_name:           { type: "string", nullable: true },
          sbom_id:            { type: "string", format: "uuid", nullable: true },
          ai_models:          { type: "integer", nullable: true, description: "AI model components detected" },
          ai_threats:         { type: "integer", nullable: true },
          ai_critical:        { type: "integer", nullable: true },
          least_agency_score: { type: "integer", nullable: true, description: "MCP authority score 0-100" },
          created_at:         { type: "string", format: "date-time" },
          updated_at:         { type: "string", format: "date-time" }
        }
      },
      VexStatement: {
        type: "object",
        properties: {
          id:               { type: "string", format: "uuid" },
          component_id:     { type: "string", format: "uuid" },
          purl:             { type: "string" },
          component_name:   { type: "string" },
          version:          { type: "string" },
          osv_id:           { type: "string" },
          status:           { type: "string" },
          justification:    { type: "string", nullable: true },
          impact_statement: { type: "string", nullable: true },
          created_at:       { type: "string", format: "date-time" },
          updated_at:       { type: "string", format: "date-time" }
        }
      }
    }
  },
  security: [{ bearerAuth: [] }],
  tags: [
    { name: "Auth",       description: "Registration and identity" },
    { name: "Apps",       description: "Application inventory" },
    { name: "SBOMs",      description: "Ingest and retrieve SBOMs" },
    { name: "Vulns",      description: "Vulnerability queries" },
    { name: "Search",     description: "Cross-org CVE exposure search" },
    { name: "Report",     description: "Org-wide risk summary" },
    { name: "Keys",       description: "API key management (org:admin)" },
    { name: "AI-BOM",     description: "AI Bill of Materials — returned inline on ingest and downloadable via SBOM download" },
    { name: "Scan",       description: "Async repo scan jobs — submit a GitHub repo, poll for completion" },
    { name: "VEX",        description: "Vulnerability Exploitability eXchange — suppress or classify known findings" },
    { name: "Billing",    description: "Plan and subscription info (org:admin scope)" }
  ],
  paths: {

    "/api/v1/register": {
      post: {
        tags: ["Auth"],
        summary: "Start a sign-up: emails a link that creates the org and shows its first API key",
        security: [],
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object", required: ["email","orgName"],
            properties: {
              email:   { type: "string", format: "email", example: "you@example.com" },
              orgName: { type: "string", example: "acme-corp" }
            }
          }}}
        },
        responses: {
          "200": { description: "Registration accepted, verification link sent by email",
            content: { "application/json": { schema: { type: "object", properties: { message: { type: "string" } } } } } },
          "400": { description: "Validation error", content: { "application/json": { schema: { "$ref": "#/components/schemas/Error" } } } },
          "429": { description: "Rate limit exceeded (5 per hour per IP)" }
        }
      }
    },

    "/api/v1/me": {
      get: {
        tags: ["Auth"],
        summary: "Return the authenticated org name and key scopes",
        responses: {
          "200": { description: "Identity",
            content: { "application/json": { schema: { type: "object", properties: {
              org:    { type: "string" },
              scopes: { type: "array", items: { type: "string" } }
            }}}}
          },
          "401": { description: "Missing or invalid API key" }
        }
      }
    },

    "/api/v1/ingest": {
      post: {
        tags: ["SBOMs"],
        summary: "Ingest a CycloneDX SBOM for an app",
        description: "Stores the SBOM, normalises components, and triggers OSV vulnerability enrichment. Use the SBOMix CLI or GitHub Action rather than calling this directly.",
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object",
            required: ["app","cyclonedx"],
            properties: {
              app:       { type: "string", example: "acme/api", description: "Unique app identifier within the org" },
              version:   { type: "string", example: "1.4.2" },
              commit:    { type: "string", example: "a1b2c3d" },
              branch:    { type: "string", example: "main" },
              cyclonedx: { type: "object", description: "CycloneDX 1.4–1.6 document" },
              spdx:      { type: "object", description: "SPDX 2.x document (optional)" },
              stats:     { type: "object", description: "Pre-computed stats from the CLI (optional)" }
            }
          }}}
        },
        responses: {
          "201": { description: "SBOM ingested successfully",
            content: { "application/json": { schema: { type: "object", properties: {
              sbomId:      { type: "string", format: "uuid" },
              appId:       { type: "string", format: "uuid" },
              components:  { type: "integer" },
              newVulns:    { type: "integer" },
              aiModels:    { type: "integer", description: "AI/ML model weight files detected" },
              aiThreats:   { type: "integer", description: "AI-BOM threat findings" },
              aiCritical:  { type: "integer", description: "Critical AI-BOM threats" },
              leastAgencyScore: { type: "integer", nullable: true, description: "MCP authority score 0-100 (100 = minimal risk)" }
            }}}}
          },
          "400": { description: "Invalid payload" },
          "401": { description: "Unauthorised" },
          "403": { description: "sbom:ingest scope required" }
        }
      }
    },

    "/api/v1/apps": {
      get: {
        tags: ["Apps"],
        summary: "List all applications for the org",
        description: "Returns each app's latest scan summary — component count, vuln count, critical count, quality score, and ecosystems. Sorted by critical count descending.",
        responses: {
          "200": {
            description: "App list",
            content: { "application/json": { schema: { type: "object", properties: {
              apps: { type: "array", items: { "$ref": "#/components/schemas/App" } }
            }}}}
          },
          "401": { description: "Unauthorised" }
        }
      }
    },

    "/api/v1/apps/{name}/sbom": {
      get: {
        tags: ["SBOMs"],
        summary: "Get latest SBOM metadata for an app",
        parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" }, example: "acme/api" }],
        responses: {
          "200": { description: "SBOM metadata (no component list — use /components)",
            content: { "application/json": { schema: { type: "object", properties: {
              id:                  { type: "string", format: "uuid" },
              version:             { type: "string", nullable: true },
              commit_sha:          { type: "string", nullable: true },
              branch:              { type: "string", nullable: true },
              component_count:     { type: "integer" },
              vulnerability_count: { type: "integer" },
              critical_count:      { type: "integer" },
              quality_score:       { type: "number", nullable: true },
              ecosystems:          { type: "array", items: { type: "string" }, nullable: true },
              elapsed_ms:          { type: "integer", nullable: true },
              created_at:          { type: "string", format: "date-time" }
            }}}}
          },
          "404": { description: "App not found" }
        }
      }
    },

    "/api/v1/apps/{name}/sbom/download": {
      get: {
        tags: ["SBOMs"],
        summary: "Download the latest SBOM in CycloneDX or SPDX format",
        parameters: [
          { name: "name", in: "path", required: true, schema: { type: "string" } },
          { name: "format", in: "query", schema: { type: "string", enum: ["cyclonedx","spdx"], default: "cyclonedx" } }
        ],
        responses: {
          "200": { description: "SBOM JSON file download",
            content: {
              "application/vnd.cyclonedx+json": { schema: { type: "object" } },
              "application/json":               { schema: { type: "object" } }
            }
          },
          "404": { description: "App not found or format not available" }
        }
      }
    },

    "/api/v1/apps/{name}/vulns": {
      get: {
        tags: ["Vulns"],
        summary: "List vulnerabilities for an app's latest SBOM",
        description: "Returns vulnerabilities from the latest SBOM, excluding any with VEX status `not_affected`. Ordered by CVSS score descending.",
        parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" } }],
        responses: {
          "200": { description: "Vulnerability list",
            content: { "application/json": { schema: { type: "object", properties: {
              vulnerabilities: { type: "array", items: { "$ref": "#/components/schemas/Vulnerability" } }
            }}}}
          },
          "404": { description: "App not found" }
        }
      }
    },

    "/api/v1/apps/{name}/components": {
      get: {
        tags: ["Apps"],
        summary: "List all components in an app's latest SBOM",
        description: "Returns every component with its vuln count and max severity. Components with vulnerabilities appear first.",
        parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" } }],
        responses: {
          "200": { description: "Component list",
            content: { "application/json": { schema: { type: "object", properties: {
              components: { type: "array", items: { "$ref": "#/components/schemas/Component" } }
            }}}}
          },
          "404": { description: "App not found" }
        }
      }
    },

    "/api/v1/apps/{name}/diff": {
      get: {
        tags: ["SBOMs"],
        summary: "Diff the two most recent SBOMs for an app",
        description: "Returns added/removed/updated components and new/resolved vulnerabilities between the last two ingests.",
        parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" } }],
        responses: {
          "200": { description: "SBOM diff",
            content: { "application/json": { schema: { type: "object", properties: {
              from:    { type: "object", properties: { id: { type: "string" }, version: { type: "string" }, created_at: { type: "string" } } },
              to:      { type: "object", properties: { id: { type: "string" }, version: { type: "string" }, created_at: { type: "string" } } },
              summary: { type: "object", properties: {
                added: { type: "integer" }, removed: { type: "integer" }, updated: { type: "integer" },
                newVulnerabilities: { type: "integer" }, resolvedVulnerabilities: { type: "integer" }
              }},
              added:               { type: "array", items: { type: "object" } },
              removed:             { type: "array", items: { type: "object" } },
              updated:             { type: "array", items: { type: "object" } },
              newVulnerabilities:  { type: "array", items: { type: "object" } },
              resolvedVulnerabilities: { type: "array", items: { type: "object" } }
            }}}}
          },
          "404": { description: "App not found" },
          "409": { description: "Fewer than two SBOMs exist for this app" }
        }
      }
    },

    "/api/v1/apps/{name}/explain": {
      post: {
        tags: ["Vulns"],
        summary: "AI-generated remediation advice for an app's vulnerabilities",
        description: "Sends the app's active vulnerabilities to the configured AI provider (default: Claude Haiku) and returns a prioritised remediation plan. Requires `EXPLAIN_API_KEY` on the server.",
        parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" } }],
        responses: {
          "200": { description: "AI explanation",
            content: { "application/json": { schema: { type: "object", properties: {
              explanation:       { type: "string" },
              vulnerabilityCount: { type: "integer" }
            }}}}
          },
          "404": { description: "App not found" },
          "501": { description: "EXPLAIN_API_KEY not configured on server" }
        }
      }
    },

    "/api/v1/search": {
      get: {
        tags: ["Search"],
        summary: "Search CVE / OSV exposure across all apps in the org",
        parameters: [
          { name: "cve", in: "query", schema: { type: "string" }, example: "CVE-2021-44228", description: "CVE or GHSA ID" },
          { name: "osv", in: "query", schema: { type: "string" }, description: "OSV ID (alias for cve param)" }
        ],
        responses: {
          "200": { description: "Search results",
            content: { "application/json": { schema: { type: "object", properties: {
              exposedApps: { type: "integer" },
              results: { type: "array", items: { type: "object", properties: {
                app:               { type: "string" },
                component:         { type: "string" },
                component_version: { type: "string" },
                severity:          { type: "string" },
                cvss_score:        { type: "number", nullable: true },
                fixed_version:     { type: "string", nullable: true },
                vex_status:        { type: "string", nullable: true }
              }}}
            }}}}
          },
          "400": { description: "Provide ?cve= or ?osv= parameter" }
        }
      }
    },

    "/api/v1/report": {
      get: {
        tags: ["Report"],
        summary: "Org-wide risk summary and top vulnerabilities",
        responses: {
          "200": { description: "Risk report",
            content: { "application/json": { schema: { type: "object", properties: {
              summary: { type: "object", properties: {
                total_apps:        { type: "integer" },
                unique_components: { type: "integer" },
                critical:          { type: "integer" },
                high:              { type: "integer" }
              }},
              topVulnerabilities: { type: "array", items: { type: "object", properties: {
                osv_id:       { type: "string" },
                cve_id:       { type: "string", nullable: true },
                severity:     { type: "string" },
                cvss_score:   { type: "number", nullable: true },
                kev:          { type: "boolean" },
                apps_affected:{ type: "integer" },
                title:        { type: "string", nullable: true }
              }}}
            }}}}
          }
        }
      }
    },

    "/api/v1/keys": {
      get: {
        tags: ["Keys"],
        summary: "List all active API keys for the org",
        description: "Requires `org:admin` scope. Plaintext keys are never returned.",
        responses: {
          "200": { description: "Key list",
            content: { "application/json": { schema: { type: "object", properties: {
              keys: { type: "array", items: { "$ref": "#/components/schemas/ApiKey" } }
            }}}}
          },
          "403": { description: "org:admin scope required" }
        }
      },
      post: {
        tags: ["Keys"],
        summary: "Create a new scoped API key",
        description: "Requires `org:admin` scope. The plaintext key is returned **once** — store it immediately.",
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object", required: ["name","scopes"],
            properties: {
              name:   { type: "string", example: "ci-pipeline" },
              scopes: { type: "array", items: { type: "string", enum: ["sbom:ingest","sbom:read","org:admin"] }, example: ["sbom:ingest"] },
              expires_in_days: { type: "integer", minimum: 1, maximum: 730, nullable: true, default: 365, description: "Key lifetime in days. Omit for 365; null for a key that never expires." }
            }
          }}}
        },
        responses: {
          "201": { description: "Key created — plaintext shown once",
            content: { "application/json": { schema: {
              allOf: [{ "$ref": "#/components/schemas/ApiKey" }, { type: "object", properties: { api_key: { type: "string" } } }]
            }}}
          },
          "400": { description: "Validation error" },
          "403": { description: "org:admin scope required" }
        }
      }
    },

    "/api/v1/keys/{id}": {
      delete: {
        tags: ["Keys"],
        summary: "Revoke an API key",
        description: "Requires `org:admin` scope. Revocation is immediate and permanent.",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Key revoked", content: { "application/json": { schema: { type: "object", properties: { revoked: { type: "boolean" } } } } } },
          "403": { description: "org:admin scope required" },
          "404": { description: "Key not found" }
        }
      }
    },

    "/api/v1/scan": {
      post: {
        tags: ["Scan"],
        summary: "Submit an async GitHub repo scan",
        description: "Clones a GitHub repository and runs the full SBOMix pipeline asynchronously. Poll GET /api/v1/scan/:jobId for status. Results are automatically ingested.",
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object", required: ["repo"],
            properties: {
              repo:  { type: "string", example: "psf/requests", description: "owner/repo or owner/repo@branch" },
              token: { type: "string", description: "GitHub token for private repos" }
            }
          }}}
        },
        responses: {
          "202": { description: "Scan job queued",
            content: { "application/json": { schema: { type: "object", properties: {
              jobId: { type: "string", format: "uuid" }
            }}}}
          },
          "400": { description: "Invalid repo or plan limit reached" },
          "401": { description: "Unauthorised" }
        }
      },
      get: {
        tags: ["Scan"],
        summary: "List recent scan jobs for the org (most recent 20)",
        responses: {
          "200": { description: "Scan job list",
            content: { "application/json": { schema: { type: "object", properties: {
              jobs: { type: "array", items: { "$ref": "#/components/schemas/ScanJob" } }
            }}}}
          }
        }
      }
    },

    "/api/v1/scan/{jobId}": {
      get: {
        tags: ["Scan"],
        summary: "Poll a scan job for status and results",
        parameters: [{ name: "jobId", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Scan job detail including AI-BOM stats once done",
            content: { "application/json": { schema: { "$ref": "#/components/schemas/ScanJob" } } }
          },
          "404": { description: "Job not found" }
        }
      }
    },

    "/api/v1/vex": {
      post: {
        tags: ["VEX"],
        summary: "Create or update a VEX statement",
        description: "Upserts a VEX statement for a component/vulnerability pair. not_affected statements suppress findings from risk reports and SBOM diff.",
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object", required: ["component_id", "osv_id", "status"],
            properties: {
              component_id:     { type: "string", format: "uuid", description: "UUID from /components" },
              osv_id:           { type: "string", example: "GHSA-jfh8-c2jp-hdp8" },
              status:           { type: "string", enum: ["not_affected", "affected", "fixed", "under_investigation"] },
              justification:    { type: "string", enum: ["component_not_present", "vulnerable_code_not_present", "vulnerable_code_cannot_be_controlled_by_adversary", "vulnerable_code_not_in_execute_path", "inline_mitigations_already_exist"] },
              impact_statement: { type: "string" }
            }
          }}}
        },
        responses: {
          "201": { description: "VEX statement created or updated",
            content: { "application/json": { schema: { "$ref": "#/components/schemas/VexStatement" } } }
          },
          "400": { description: "Validation error" },
          "404": { description: "Component not found in this org" }
        }
      },
      get: {
        tags: ["VEX"],
        summary: "List VEX statements for the org",
        parameters: [
          { name: "osv_id", in: "query", schema: { type: "string" }, description: "Filter by vulnerability ID" },
          { name: "component_id", in: "query", schema: { type: "string", format: "uuid" }, description: "Filter by component" }
        ],
        responses: {
          "200": { description: "VEX statements",
            content: { "application/json": { schema: { type: "object", properties: {
              statements: { type: "array", items: { "$ref": "#/components/schemas/VexStatement" } }
            }}}}
          }
        }
      }
    },

    "/api/v1/vex/{id}": {
      delete: {
        tags: ["VEX"],
        summary: "Revoke a VEX statement",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Revoked", content: { "application/json": { schema: { type: "object", properties: { revoked: { type: "boolean" } } } } } },
          "404": { description: "Statement not found" }
        }
      }
    },

    "/api/v1/billing": {
      get: {
        tags: ["Billing"],
        summary: "Get current plan, subscription status, and limits",
        responses: {
          "200": { description: "Billing info",
            content: { "application/json": { schema: { type: "object", properties: {
              plan:               { type: "string", enum: ["free", "starter", "team", "business", "enterprise"] },
              status:             { type: "string", nullable: true },
              current_period_end: { type: "string", format: "date-time", nullable: true },
              has_payment_method: { type: "boolean" },
              limits: { type: "object", properties: {
                apps:          { type: "integer" },
                scansPerMonth: { type: "integer" },
                seats:         { type: "integer" },
                retentionDays: { type: "integer" }
              }}
            }}}}
          },
          "403": { description: "org:admin scope required" }
        }
      }
    }
  }
};

SwaggerUIBundle({
  spec,
  dom_id: '#swagger-ui',
  presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
  layout: 'BaseLayout',
  deepLinking: true,
  defaultModelsExpandDepth: 1,
  defaultModelExpandDepth: 1,
  displayRequestDuration: true,
  tryItOutEnabled: true,
});
