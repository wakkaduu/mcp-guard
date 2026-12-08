# MCP-Guard Architecture Specification

MCP-Guard is a zero-trust security proxy, SHA-256 tool-manifest lockfile (`mcp-lock.json`), and interactive attack playground for the Model Context Protocol (MCP), engineered to run in a single Node 22+ container within Deployxa's 512 MB RAM free tier.

## 1. Three-Layer Defense Model

### Layer 1 — Deterministic Lockfile & Argument Firewall (Always Active, Zero Network)
1. **Tool-Manifest Lockfile (`mcp-lock.json` v1)**: Pins canonical SHA-256 digests of every approved MCP 2025-06-18 tool object (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`, and arbitrary extension fields) plus a recomputed combined server `manifestSha256`. Runtime drift, duplicate tool names, tampered lockfile headers, or unpinned `tools/call` invocations trigger `RUG_PULL_MUTATION`.
2. **Unicode & Hidden-Text Inspector**: Scans raw tool manifests and arguments *prior* to normalization for `\p{Default_Ignorable_Code_Point}`, zero-width/filler characters (`U+200B..U+200F`, `U+2060..U+206F`, `U+FEFF`, `U+00AD`, `U+034F`, `U+061C`, `U+115F`, `U+1160`, `U+180E`, `U+2800`, `U+3164`, `U+FFA0`), variation selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF` outside strict pictograph sequences), bidirectional overrides/isolates (`U+202A..U+202E`, `U+2066..U+2069`), Unicode Tags (`U+E0000..U+E007F` with ASCII prompt decoding), and mixed-script/homoglyph tokens, raising `UNICODE_INJECTION`.
3. **Manifest Poisoning & Cross-Server Shadowing Detector**: Scans all tool fields and schema property keys (across raw, hidden-stripped, and NFKC + confusable-folded views) for coercive tags/directives (`TOOL_POISONING_MCP03`) and separator/case/homoglyph-folded tool collisions or behavioral redirection across servers (`CROSS_SERVER_SHADOWING`).
4. **Argument Firewall**: Inspects `tools/call` payloads (5-pass URL decoding, NFKC folding, pre-normalization `../` checks, and post-`path.posix.normalize()` sensitive-path checks) for path traversal (`PATH_TRAVERSAL_CWE22`), shell/command injection (`COMMAND_INJECTION_MCP05`), and outbound secret exfiltration (`SECRET_EXFILTRATION`) with ubiquitous secret redaction across all emitted diagnostics.

### Layer 2 — Optional Free-Tier Semantic Classifier (Graceful Fallback)
- Evaluates suspicious tool descriptions for indirect prompt injection (`TOOL_POISONING_MCP03`) using external free-tier inference:
  - **Primary**: Groq (`GROQ_API_KEY`)
  - **Secondary**: Cloudflare Workers AI (`CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKEN`)
  - **Fallback**: Layer-1-only deterministic mode when neither provider is configured or reachable.

### Layer 3 — Embedded Mock MCP Servers & Interactive Playground
- Self-contained vulnerable and hardened mock MCP servers served from the same process for live demonstration of attacks and mitigations without external dependencies.

## 2. `mcp-lock.json` Canonicalization & SHA-256 Rules

To guarantee identical digests across runtimes, OSes, and JSON serializers, `canonicalizeToolDefinition(tool)` hashes the **entire** MCP 2025-06-18 tool object in strict order:

1. **Bounded Depth Guard**: Enforce a hard nesting limit (`maxDepth = 64`), throwing a typed `CanonicalizationError('MAX_DEPTH_EXCEEDED')` (handled fail-closed as `CRITICAL` / `BLOCK`) rather than allowing V8 stack overflow.
2. **Raw Hidden-Character Inspection**: Inspect every string and object key *before* any Unicode normalization, recording forbidden invisible, variation-selector, BiDi, and Tag code points.
3. **UTF-8 NFC Normalization & Collision Rejection**: Apply `.normalize('NFC')` to all strings and object keys. If two distinct raw keys in the same object normalize to the same NFC key (e.g. `"e\u0301"` and `"é"`), throw `CanonicalizationError('NFC_KEY_COLLISION')`.
4. **Null-Prototype Recursive Sorted Object Keys**: Construct canonical objects via `Object.create(null)` and `Object.defineProperty(...)` (preserving own `"__proto__"` keys without prototype mutation), sorting keys lexicographically by UTF-16 code unit (`a < b ? -1 : a > b ? 1 : 0`), omitting keys whose value is `undefined` while preserving `""` (distinguishing omitted `description` from `description: ""`). Arrays preserve element order; non-finite numbers (`NaN`, `Infinity`) are rejected.
5. **Stable JSON Serialization & Digest**: Serialize with `JSON.stringify` (no whitespace) and compute the lowercase 64-character hex `SHA-256` digest over the UTF-8 bytes.

## 3. Memory Budget & Honest Limits

- **Container Ceiling**: 512 MB RAM (Deployxa free tier).
- **Target Steady-State Budget**: `< 200 MB` RSS (`node:22-alpine` + Hono + React static bundle).
- **Honest Limits**:
  - **No local transformer/LLM weights**: Running local models would exceed the 512 MB RSS limit; semantic classification relies on optional external APIs with deterministic Layer-1 fallback.
  - **IEEE-754 Integer Precision (`> 2^53 - 1`)**: Standard `JSON.parse` / `JSON.stringify` in JavaScript uses IEEE-754 double-precision floats; integers exceeding `Number.MAX_SAFE_INTEGER` (`9007199254740991`) lose exact least-significant-digit fidelity prior to canonicalization unless encoded as strings.
  - **Trust-On-First-Use (TOFU)**: Initial `mcp-lock.json` generation pins what the server reports at lock time; operators must review initial tool definitions before committing the lockfile.
  - **Ephemeral Audit State**: Single-container deployments keep audit telemetry in bounded memory without external database persistence.
  - **Heuristic Argument Firewall**: Pattern-based argument checks reduce common CWE-22 / MCP-05 / exfiltration vectors but do not replace OS-level sandboxing of upstream MCP servers.
