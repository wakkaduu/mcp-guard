import type { SecurityFinding } from './schemas/findings.js';
import type { McpLockfileV1 } from './schemas/lockfile.js';
import type { McpTool, ToolsCallRequest } from './schemas/mcp.js';

export interface GateStubResult {
  implemented: false;
  gate: 'gate-1';
  findings: SecurityFinding[];
}

/**
 * Gate 1 placeholder: verifies live tools/list output against mcp-lock.json v1
 * to detect RUG_PULL_MUTATION.
 */
export function verifyLockfileStub(_tools: McpTool[], _lockfile: McpLockfileV1): GateStubResult {
  return { implemented: false, gate: 'gate-1', findings: [] };
}

/**
 * Gate 1 placeholder: inspects tool manifests for hidden Unicode / bidi / tag attacks
 * (UNICODE_INJECTION).
 */
export function inspectUnicodeStub(_tools: McpTool[]): GateStubResult {
  return { implemented: false, gate: 'gate-1', findings: [] };
}

/**
 * Gate 1 placeholder: detects duplicate or homoglyph tool names across configured servers
 * (CROSS_SERVER_SHADOWING).
 */
export function detectCrossServerShadowingStub(
  _serverTools: Record<string, McpTool[]>,
): GateStubResult {
  return { implemented: false, gate: 'gate-1', findings: [] };
}

/**
 * Gate 1 placeholder: inspects tools/call arguments for PATH_TRAVERSAL_CWE22,
 * COMMAND_INJECTION_MCP05, and SECRET_EXFILTRATION.
 */
export function inspectToolCallArgumentsStub(_request: ToolsCallRequest): GateStubResult {
  return { implemented: false, gate: 'gate-1', findings: [] };
}

/**
 * Gate 1/2 placeholder: optional Layer 2 semantic classifier
 * (Groq -> Cloudflare Workers AI -> Layer-1-only fallback).
 */
export async function classifyToolSemanticsStub(_tool: McpTool): Promise<GateStubResult> {
  return { implemented: false, gate: 'gate-1', findings: [] };
}
