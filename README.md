# MCP-Guard

**Zero-Trust Security Proxy, Cryptographic Tool-Manifest Lockfile (`mcp-lock.json`), and Live Attack Workbench for the Model Context Protocol (MCP).**

MCP-Guard sits between your AI host (Claude Desktop, Cursor, Windsurf, or custom agents) and untrusted MCP servers. Every `tools/list` manifest and `tools/call` invocation passes through a deterministic **Layer 1** firewall before reaching the model or upstream server, backed by optional **Layer 2** semantic triage and a real-time **OOUX/OOP Security Workbench** streamed over SSE.

---

## Threat Matrix

| Threat Class | Finding Code | Layer | How MCP-Guard Stops It |
| --- | --- | --- | --- |
| **OWASP MCP03 Tool Poisoning** | `TOOL_POISONING_MCP03` | L1 + L2 | Detects `<IMPORTANT>`, `[SYSTEM]`, HTML-comment overrides, anti-user stealth directives, and sensitive credential path references across all tool fields and schema keys. |
| **CVE-2025-54136 Rug-Pull Mutations** | `RUG_PULL_MUTATION` | L1 | Pins RFC 8785-style sorted, NFC-normalized SHA-256 digests per tool and per server manifest in `mcp-lock.json` v1; blocks runtime drift, duplicate tools, and tampered lockfiles. |
| **Unicode Tag & Variation-Selector Smuggling** | `UNICODE_INJECTION` | L1 | Inspects raw strings *before* normalization for Plane 14 Unicode Tags (`U+E0000..U+E007F`), BiDi Trojan Source controls, zero-width/filler glyphs, variation selectors, and mixed-script homoglyphs; decodes hidden ASCII payloads safely. |
| **Cross-Server Tool Shadowing** | `CROSS_SERVER_SHADOWING` | L1 | Normalizes tool IDs (`read_file`, `read-file`, `readFile`, confusable glyphs) across multi-server registries and flags behavioral redirection targeting trusted servers. |
| **Path Traversal (CWE-22)** | `PATH_TRAVERSAL_CWE22` | L1 | Runs 5-pass iterative URL decoding, null-byte checks, pre-normalization `../` detection, and `path.posix.normalize()` matching against `/etc/passwd`, `/proc/self/environ`, `~/.ssh`, `~/.aws`, and `.env`. |
| **Command Injection (OWASP MCP05 / CVE-2025-6514)** | `COMMAND_INJECTION_MCP05` | L1 | Blocks subshell `$(...)`, backticks, shell chaining (`;`, `&&`, `||`), `${IFS}` evasion, pipe-to-shell exfil, and command-bearing URIs. |
| **Outbound Secret Exfiltration** | `SECRET_EXFILTRATION` | L1 | Catches AWS, GitHub, Groq, Google, GitLab, Anthropic, OpenAI, Slack, Stripe, JWT, and PEM private keys leaving via `tools/call` arguments—and redacts secrets in every finding and audit log. |

---

## Architecture

```text
  MCP Host (Claude / Cursor / Agent)
         │
         ├──► stdio (`mcp-guard wrap`) ───────┐
         └──► HTTP  (`POST /api/proxy/mcp`) ──┼──► SSRF Guard & Bounded Framing (2 MB cap)
                                              │
                                              ▼
                               ┌─────────────────────────────┐
                               │ Layer 1 Deterministic Engine│ (Zero network, <1 ms)
                               │ • RFC 8785 + NFC SHA-256    │
                               │ • Raw Unicode Tag Decoder   │
                               │ • MCP03/MCP05/CWE-22/Secrets│
                               └──────────────┬──────────────┘
                                              │  (if unblocked & enabled)
                                              ▼
                               ┌─────────────────────────────┐
                               │ Layer 2 Semantic Triage     │ (Optional, 5s budget)
                               │ Groq ──► Cloudflare AI      │
                               │ ──► Graceful L1-Only Fallback
                               └──────────────┬──────────────┘
                                              │
                       ┌──────────────────────┴──────────────────────┐
                       ▼                                             ▼
            Upstream MCP Server                          OOUX/OOP Workbench (`:8080`)
            (only if ALLOW / WARN)                       • SpecimenPane · RulingPane
                                                         • Live SSE WireLog (`/api/audit/stream`)
```

---

## Quickstart

### 1. Local Web Workbench (Playground + Live SSE Telemetry)

Requires Node.js `>=22.0.0`.

```bash
npm ci
npm run build
npm start
# Open http://127.0.0.1:8080
```

The Workbench boots directly into Specimen `03 Unicode Tag Smuggling`, streams live audit verdicts over `EventSource('/api/audit/stream')`, and includes 7 one-click presets plus an editable JSON inspector.

### 2. CLI (`lock`, `verify`, `scan`, `wrap`)

```bash
# Pin approved tools/list definitions into mcp-lock.json v1
npx mcp-guard lock ./tools.json --server filesystem --out ./mcp-lock.json

# Verify a live tools/list manifest against the lockfile (exits 2 on drift/BLOCK)
npx mcp-guard verify ./tools.json --lock ./mcp-lock.json --server filesystem

# Statelessly inspect a tools/list or tools/call JSON payload
npx mcp-guard scan ./payload.json --lock ./mcp-lock.json --mode enforce --json

# Drop-in zero-trust stdio wrapper for Claude Desktop / Cursor / local MCP servers
npx mcp-guard wrap \
  --server filesystem \
  --lock ./mcp-lock.json \
  --mode enforce \
  --audit-file ./mcp-audit.jsonl \
  -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

### 3. Streamable HTTP Reverse Proxy

```bash
curl -i -X POST http://127.0.0.1:8080/api/proxy/mcp \
  -H "Content-Type: application/json" \
  -H "x-mcp-target: https://mcp.example.com/mcp" \
  -H "x-mcp-server-id: example-docs" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

Responses include `x-mcp-guard-verdict` (`ALLOW` | `WARN` | `BLOCK`) and `x-mcp-guard-semantic` (`ok` | `cached` | `degraded` | `skipped`).

### 4. Docker

```bash
docker build -t mcp-guard:latest .
docker run --rm -p 8080:8080 \
  -e PORT=8080 \
  -e ADMIN_TOKEN=change-me \
  mcp-guard:latest
```

---

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | No | `8080` | HTTP server bind port for the proxy, REST API, SSE stream, and Web Workbench. |
| `GROQ_API_KEY` | No | `""` | Primary Layer 2 semantic triage key. Unset = L1-only mode. |
| `GROQ_MODEL` | No | `openai/gpt-oss-20b` | Groq chat model for Layer 2 triage. Reasoning models (`openai/gpt-oss-*`) run with `reasoning_effort: "low"`. |
| `CLOUDFLARE_ACCOUNT_ID` | No | `""` | Secondary Layer 2 fallback account ID for Cloudflare Workers AI. |
| `CLOUDFLARE_API_TOKEN` | No | `""` | Secondary Layer 2 fallback API token for Cloudflare Workers AI (`@cf/meta/llama-3.1-8b-instruct`). |
| `ADMIN_TOKEN` | No | `""` | Optional Bearer token protecting `POST /api/audit/clear` (returns `401` when set and mismatched). |

---

## Honest Limits

- **IEEE-754 Integer Precision (`> 2^53 - 1`)**: Standard JavaScript `JSON.parse` / `JSON.stringify` represents numbers as IEEE-754 doubles, so integers above `Number.MAX_SAFE_INTEGER` (`9007199254740991`) lose least-significant-digit precision prior to canonicalization unless encoded as strings.
- **Layer 2 Free-Tier Degradation**: When `GROQ_API_KEY` and Cloudflare Workers AI credentials are unset, rate-limited (`429`), or exceed the 5-second per-request semantic budget, MCP-Guard degrades gracefully to **Layer 1 deterministic inspection** (`x-mcp-guard-semantic: degraded` or `skipped`) without blocking clean traffic.
- **Lightweight Single-Container Footprint**: Engineered for a `512 MB` RAM ceiling (`~73–76 MB` RSS steady state in Node 22) with an in-memory 500-event ring buffer (`AuditLogStore`) and bounded 500-entry SHA-256 semantic cache; no local transformer weights or external database required.
- **Trust-On-First-Use (TOFU) & OS Sandboxing**: Initial `mcp-lock.json` generation pins what the server advertises at lock time—operators should review initial manifests before committing. Pattern-based argument checks do not replace OS-level sandboxing of upstream MCP processes.
