# MCP-Guard Architecture Specification

MCP-Guard is a zero-trust security proxy, SHA-256 tool-manifest lockfile (`mcp-lock.json`), and interactive attack playground for the Model Context Protocol (MCP), engineered to run in a single Node 22+ container within Deployxa's 512 MB RAM free tier.

## 1. Three-Layer Defense Model

### Layer 1 — Deterministic Lockfile & Argument Firewall (Always Active, Zero Network)
1. **Tool-Manifest Lockfile (`mcp-lock.json` v1)**: Pins canonical SHA-256 digests of every approved tool's `name`, `description`, `inputSchema`, and `annotations`. Any runtime drift triggers `RUG_PULL_MUTATION`.
2. **Unicode & Hidden-Text Inspector**: Scans raw tool manifests and arguments prior to normalization for zero-width characters (`U+200B..U+200F`, `U+FEFF`, `U+2060..U+2064`), bidirectional overrides/isolates (`U+202A..U+202E`, `U+2066..U+2069`), and Unicode Tags (`U+E0000..U+E007F`), raising `UNICODE_INJECTION`.
3. **Cross-Server Shadowing Detector**: Detects duplicate or homoglyph tool names across multiple upstream MCP servers (`CROSS_SERVER_SHADOWING`).
4. **Argument Firewall**: Inspects `tools/call` payloads for path traversal (`PATH_TRAVERSAL_CWE22`), shell/command injection (`COMMAND_INJECTION_MCP05`), and secret/token exfiltration patterns (`SECRET_EXFILTRATION`).

### Layer 2 — Optional Free-Tier Semantic Classifier (Graceful Fallback)
- Evaluates suspicious tool descriptions for indirect prompt injection (`TOOL_POISONING_MCP03`) using external free-tier inference:
  - **Primary**: Groq (`GROQ_API_KEY`)
  - **Secondary**: Cloudflare Workers AI (`CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKEN`)
  - **Fallback**: Layer-1-only deterministic mode when neither provider is configured or reachable.

### Layer 3 — Embedded Mock MCP Servers & Interactive Playground
- Self-contained vulnerable and hardened mock MCP servers served from the same process for live demonstration of attacks and mitigations without external dependencies.

## 2. `mcp-lock.json` Canonicalization & SHA-256 Rules

To guarantee identical digests across runtimes, OSes, and JSON serializers, `canonicalizeToolDefinition(tool)` applies these steps in strict order:

1. **Raw Hidden-Character Inspection**: Inspect every string and object key *before* any Unicode normalization, recording any forbidden invisible/bidi/tag code points.
2. **UTF-8 NFC Normalization Check**: Apply `.normalize('NFC')` to all strings and object keys, tracking whether normalization altered the input.
3. **Recursive Sorted Object Keys**: Recursively sort all object keys lexicographically by UTF-16 code unit (`a < b ? -1 : a > b ? 1 : 0`), omitting keys whose value is `undefined`. Arrays preserve element order. Non-finite numbers (`NaN`, `Infinity`) are rejected.
4. **Stable JSON Serialization & Digest**: Serialize with `JSON.stringify` (no whitespace) and compute the lowercase 64-character hex `SHA-256` digest over the UTF-8 bytes.

## 3. Memory Budget & Honest Limits

- **Container Ceiling**: 512 MB RAM (Deployxa free tier).
- **Target Steady-State Budget**: `< 200 MB` RSS (`node:22-alpine` + Hono + React static bundle).
- **Honest Limits**:
  - **No local transformer/LLM weights**: Running local models would exceed the 512 MB RSS limit; semantic classification relies on optional external APIs with deterministic Layer-1 fallback.
  - **Trust-On-First-Use (TOFU)**: Initial `mcp-lock.json` generation pins what the server reports at lock time; operators must review initial tool definitions before committing the lockfile.
  - **Ephemeral Audit State**: Single-container deployments keep audit telemetry in bounded memory without external database persistence.
  - **Heuristic Argument Firewall**: Pattern-based argument checks reduce common CWE-22 / MCP-05 / exfiltration vectors but do not replace OS-level sandboxing of upstream MCP servers.
