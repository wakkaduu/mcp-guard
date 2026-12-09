export type Verdict = 'ALLOW' | 'WARN' | 'BLOCK';
export type EngineMode = 'enforce' | 'audit';
export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type DetectionLayer = 'layer1_deterministic' | 'layer2_semantic';
export type SemanticProviderName = 'groq' | 'cloudflare';
export type SemanticStatusLabel = 'ok' | 'cached' | 'degraded' | 'skipped';
export type AuditTransport = 'stdio' | 'http' | 'inspect';
export type AuditDirection = 'client->server' | 'server->client';

export type SecurityFindingCode =
  | 'TOOL_POISONING_MCP03'
  | 'RUG_PULL_MUTATION'
  | 'UNICODE_INJECTION'
  | 'CROSS_SERVER_SHADOWING'
  | 'PATH_TRAVERSAL_CWE22'
  | 'COMMAND_INJECTION_MCP05'
  | 'SECRET_EXFILTRATION';

export type MutatedField =
  | 'description'
  | 'inputSchema'
  | 'annotations'
  | 'title'
  | 'outputSchema'
  | '_meta'
  | 'extensions'
  | 'rawInvisibleCharacters';

export interface HiddenCharMatch {
  path: string;
  codePoints: string[];
}

export interface SecurityFinding {
  code: SecurityFindingCode;
  severity: FindingSeverity;
  layer: DetectionLayer;
  title: string;
  message: string;
  serverId?: string;
  toolName?: string;
  fieldPath?: string;
  codePoints?: string[];
  revealedText?: string;
  evidence?: Record<string, unknown>;
}

export interface McpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema: {
    type: 'object';
    properties?: Record<string, unknown>;
    required?: string[];
    [key: string]: unknown;
  };
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface LockedToolEntry {
  name: string;
  sha256: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  titleSha256?: string;
  outputSchemaSha256?: string;
  annotationsSha256?: string;
  metaSha256?: string;
  extensionsSha256?: string;
  hasHiddenUnicode?: boolean;
  approvedAt: string;
}

export interface LockedServerEntry {
  serverId: string;
  manifestSha256?: string;
  command?: string;
  args?: string[];
  url?: string;
  tools: Record<string, LockedToolEntry>;
}

export interface McpLockfileV1 {
  lockfileVersion: 1;
  generatedAt: string;
  canonicalization: 'rfc8785-sorted-nfc-v1';
  servers: Record<string, LockedServerEntry>;
}

export interface ToolMutationDiff {
  toolName: string;
  expectedSha256: string;
  actualSha256: string;
  changedFields: MutatedField[];
  hiddenCharactersDetected: HiddenCharMatch[];
}

export interface LockfileDiff {
  serverId: string;
  serverFound: boolean;
  manifestMatch: boolean;
  expectedManifestSha256?: string;
  actualManifestSha256: string;
  unchangedTools: string[];
  mutatedTools: ToolMutationDiff[];
  addedTools: string[];
  removedTools: string[];
  duplicateTools?: string[];
}

export interface SemanticInspectionMetadata {
  executed: boolean;
  provider: string;
  cached: boolean;
  degraded: boolean;
  reason?: string;
  skippedOverCap?: number;
  skippedBudget?: number;
}

export interface InspectionResult {
  verdict: Verdict;
  mode: EngineMode;
  serverId: string;
  riskScore: number;
  findings: SecurityFinding[];
  durationMs: number;
  lockfileDiff?: LockfileDiff;
  semantic?: SemanticInspectionMetadata;
}

export interface SemanticClassifierStatus {
  enabled: boolean;
  providers: {
    groq: { configured: boolean; model: string };
    cloudflare: { configured: boolean; model: string };
  };
  activeProviders: SemanticProviderName[];
  cache: {
    size: number;
    maxEntries: number;
    hits: number;
    misses: number;
  };
}

export interface HealthResponse {
  status: 'ok';
  service: 'mcp-guard';
  version: string;
  uptimeSec: number;
  memoryRssMb: number;
  semanticProviders: SemanticClassifierStatus;
}

export interface InspectRequest {
  serverId?: string;
  mode?: EngineMode;
  enableSemantic?: boolean;
  payload: unknown;
  lockfile?: McpLockfileV1;
  registry?: Record<string, McpTool[]>;
}

export interface InspectEnvelopeResponse {
  result: InspectionResult;
  semanticHeader: SemanticStatusLabel;
  verdictHeader: Verdict | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  transport: AuditTransport;
  direction: AuditDirection;
  serverId: string;
  method: string;
  toolName?: string;
  verdict: Verdict;
  riskScore: number;
  findings: SecurityFinding[];
  durationMs: number;
  blocked: boolean;
}

export interface AuditStats {
  total: number;
  allowed: number;
  warned: number;
  blocked: number;
  avgDurationMs: number;
  bufferSize: number;
  maxEntries: number;
}

export interface AuditListResponse {
  stats: AuditStats;
  entries: AuditEvent[];
}

export interface AuditClearResponse {
  status: 'cleared';
  stats: AuditStats;
}

export class ApiHttpError extends Error {
  public readonly status: number;
  public readonly code?: string;
  public readonly retryAfterSec?: number;

  constructor(
    message: string,
    status: number,
    options?: { code?: string; retryAfterSec?: number },
  ) {
    super(message);
    this.name = 'ApiHttpError';
    this.status = status;
    this.code = options?.code;
    this.retryAfterSec = options?.retryAfterSec;
  }
}

const VALID_SEMANTIC_LABELS = new Set<SemanticStatusLabel>([
  'ok',
  'cached',
  'degraded',
  'skipped',
]);

function parseSemanticHeader(raw: string | null): SemanticStatusLabel {
  if (raw && VALID_SEMANTIC_LABELS.has(raw as SemanticStatusLabel)) {
    return raw as SemanticStatusLabel;
  }
  return 'skipped';
}

function parseVerdictHeader(raw: string | null): Verdict | null {
  if (raw === 'ALLOW' || raw === 'WARN' || raw === 'BLOCK') {
    return raw;
  }
  return null;
}

function describeUpstreamFailure(status: number, fallbackLabel: string): string {
  if (status === 403) {
    return 'Blocked before reaching MCP-Guard — an upstream proxy or firewall rejected the request';
  }
  if (status === 502 || status === 503 || status === 504) {
    return 'MCP-Guard server is unreachable or still starting — the gateway returned an error page';
  }
  return `${fallbackLabel} — the server returned a non-JSON error page`;
}

/**
 * Base64 of the UTF-8 JSON request. Sent as `{ encodedPayload }` so edge WAFs do not reject
 * attack specimens (path traversal, shell injection, secrets) before MCP-Guard inspects them.
 */
export function encodeInspectEnvelope(request: InspectRequest): { encodedPayload: string } {
  const bytes = new TextEncoder().encode(JSON.stringify(request));
  let binary = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return { encodedPayload: btoa(binary) };
}

async function throwForFailedResponse(res: Response, fallbackLabel: string): Promise<never> {
  let message = `${fallbackLabel} (HTTP ${res.status})`;
  let code: string | undefined;
  let retryAfterSec: number | undefined;

  const headerRetry = res.headers.get('retry-after');
  if (headerRetry) {
    const parsed = Number.parseInt(headerRetry, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      retryAfterSec = parsed;
    }
  }

  const contentType = res.headers.get('content-type') ?? '';
  if (!/\bjson\b/i.test(contentType)) {
    // e.g. an edge WAF / load balancer HTML page: MCP-Guard never saw the request.
    throw new ApiHttpError(describeUpstreamFailure(res.status, fallbackLabel), res.status, {
      code: 'UPSTREAM_NON_JSON',
      ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
    });
  }

  try {
    const body = (await res.json()) as Record<string, unknown>;
    if (typeof body['error'] === 'string' && body['error'].length > 0) {
      message = body['error'];
    }
    if (typeof body['code'] === 'string') {
      code = body['code'];
    }
    if (typeof body['retryAfterSec'] === 'number') {
      retryAfterSec = body['retryAfterSec'];
    }
  } catch {
    // Non-JSON error body: fall back to status summary
  }

  throw new ApiHttpError(message, res.status, {
    ...(code !== undefined ? { code } : {}),
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
  });
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const res = await fetch('/health', {
    method: 'GET',
    cache: 'no-store',
    ...(signal ? { signal } : {}),
  });
  if (!res.ok) {
    return throwForFailedResponse(res, 'Health check failed');
  }
  return (await res.json()) as HealthResponse;
}

export async function inspectPayload(
  request: InspectRequest,
  signal?: AbortSignal,
): Promise<InspectEnvelopeResponse> {
  const res = await fetch('/api/inspect', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify(encodeInspectEnvelope(request)),
    ...(signal ? { signal } : {}),
  });

  if (!res.ok) {
    return throwForFailedResponse(res, 'Inspection request failed');
  }

  const result = (await res.json()) as InspectionResult;
  return {
    result,
    semanticHeader: parseSemanticHeader(res.headers.get('x-mcp-guard-semantic')),
    verdictHeader: parseVerdictHeader(res.headers.get('x-mcp-guard-verdict')),
  };
}

export async function fetchAuditLog(
  limit?: number,
  signal?: AbortSignal,
): Promise<AuditListResponse> {
  const query =
    limit !== undefined && Number.isFinite(limit) && limit >= 0
      ? `?limit=${Math.floor(limit)}`
      : '';
  const res = await fetch(`/api/audit${query}`, {
    method: 'GET',
    cache: 'no-store',
    ...(signal ? { signal } : {}),
  });
  if (!res.ok) {
    return throwForFailedResponse(res, 'Failed to fetch audit log');
  }
  return (await res.json()) as AuditListResponse;
}

export async function clearAuditLog(
  adminToken?: string,
  signal?: AbortSignal,
): Promise<AuditClearResponse> {
  const headers: Record<string, string> = {
    accept: 'application/json',
  };
  const trimmedToken = adminToken?.trim();
  if (trimmedToken) {
    headers['authorization'] = `Bearer ${trimmedToken}`;
  }

  const res = await fetch('/api/audit/clear', {
    method: 'POST',
    headers,
    ...(signal ? { signal } : {}),
  });

  if (!res.ok) {
    return throwForFailedResponse(res, 'Failed to clear audit log');
  }

  return (await res.json()) as AuditClearResponse;
}

export type StreamConnectionState = 'connecting' | 'connected' | 'reconnecting';
