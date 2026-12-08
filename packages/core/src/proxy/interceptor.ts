import {
  McpGuardEngine,
  type EngineMode,
  type InspectionResult,
} from '../engine.js';
import type { SecurityFinding, Verdict } from '../schemas/findings.js';
import type { McpLockfileV1 } from '../schemas/lockfile.js';
import { McpToolSchema, type JsonRpcId, type McpTool } from '../schemas/mcp.js';
import { redactSecrets } from '../secretPatterns.js';
import {
  AuditLogStore,
  type AuditTransport,
} from './auditStore.js';

export const JSONRPC_ERR_PARSE_ERROR = -32700;
export const JSONRPC_ERR_INVALID_REQUEST = -32600;
export const MCP_GUARD_ERR_TOOL_CALL_BLOCKED = -32001;
export const MCP_GUARD_ERR_TOOLS_LIST_BLOCKED = -32002;

export const DEFAULT_MAX_PENDING_REQUESTS = 1000;
export const DEFAULT_PENDING_TTL_MS = 60_000;
export const DEFAULT_MAX_KNOWN_SERVERS = 100;
export const DEFAULT_MAX_TOOLS_PER_SERVER = 200;

export interface TrackedRequestInfo {
  method: string;
  serverId: string;
  createdAt: number;
}

export interface PendingRequestTrackerOptions {
  maxPending?: number;
  ttlMs?: number;
  now?: () => number;
}

/**
 * Bounded, TTL-evicting JSON-RPC request tracker (`maxPending = 1000`, `ttlMs = 60_000`)
 * preserving distinct string vs number IDs (`"1"` vs `1`).
 */
export class PendingRequestTracker {
  private readonly maxPending: number;
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly entries = new Map<string, TrackedRequestInfo>();

  constructor(options: PendingRequestTrackerOptions = {}) {
    this.maxPending = options.maxPending ?? DEFAULT_MAX_PENDING_REQUESTS;
    this.ttlMs = options.ttlMs ?? DEFAULT_PENDING_TTL_MS;
    this.now = options.now ?? (() => Date.now());
  }

  private encodeKey(id: string | number, scope?: string): string {
    const prefix = scope !== undefined ? `${scope}::` : '';
    return `${prefix}${typeof id}:${String(id)}`;
  }

  public prune(): number {
    const cutoff = this.now() - this.ttlMs;
    let evicted = 0;
    for (const [key, info] of this.entries.entries()) {
      if (info.createdAt <= cutoff) {
        this.entries.delete(key);
        evicted++;
      } else {
        // Map preserves insertion order; remaining items are newer
        break;
      }
    }
    return evicted;
  }

  public track(
    id: string | number,
    info: { method: string; serverId: string },
    scope?: string,
  ): void {
    this.prune();
    const key = this.encodeKey(id, scope);
    if (this.entries.has(key)) {
      this.entries.delete(key);
    }
    while (this.entries.size >= this.maxPending) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }
    this.entries.set(key, {
      method: info.method,
      serverId: info.serverId,
      createdAt: this.now(),
    });
  }

  public consume(id: string | number, scope?: string): TrackedRequestInfo | undefined {
    this.prune();
    const key = this.encodeKey(id, scope);
    const info = this.entries.get(key);
    if (info !== undefined) {
      this.entries.delete(key);
    }
    return info;
  }

  public peek(id: string | number, scope?: string): TrackedRequestInfo | undefined {
    this.prune();
    return this.entries.get(this.encodeKey(id, scope));
  }

  public get size(): number {
    this.prune();
    return this.entries.size;
  }

  public clear(): void {
    this.entries.clear();
  }
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: Record<string, unknown>;
}

export interface JsonRpcSyntheticErrorResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export interface InterceptContext {
  serverId: string;
  transport: AuditTransport;
  mode?: EngineMode;
  lockfile?: McpLockfileV1;
  knownServers?: Record<string, McpTool[]>;
  requestScope?: string;
  enableSemantic?: boolean;
  signal?: AbortSignal;
}

export interface ClientInterceptDecision {
  action: 'forward' | 'block';
  verdict: Verdict;
  riskScore: number;
  findings: SecurityFinding[];
  /** Message (single object or filtered batch array) to forward upstream when action === 'forward'. */
  forwardMessage?: unknown;
  /**
   * Synthetic JSON-RPC error response (single object or batch array) when a request with an `id`
   * is blocked. Undefined when all blocked items were notifications without an `id`.
   */
  syntheticErrorResponse?: JsonRpcSyntheticErrorResponse | JsonRpcSyntheticErrorResponse[];
  /**
   * Synthetic error responses for blocked items inside a partially forwarded batch.
   */
  immediateErrorResponses?: JsonRpcSyntheticErrorResponse[];
}

export interface ServerInterceptDecision {
  action: 'forward' | 'replace' | 'drop';
  verdict: Verdict;
  riskScore: number;
  findings: SecurityFinding[];
  /** Outbound JSON-RPC message (original or rewritten error response) to deliver to client. */
  outputMessage?: unknown;
}

export interface McpProxyInterceptorOptions {
  engine?: McpGuardEngine;
  auditStore?: AuditLogStore;
  tracker?: PendingRequestTracker;
  defaultMode?: EngineMode;
  maxKnownServers?: number;
  maxToolsPerServer?: number;
}

function summarizeFindings(findings: readonly SecurityFinding[]): string {
  if (findings.length === 0) {
    return 'policy violation';
  }
  const codes = Array.from(new Set(findings.map((f) => f.code)));
  const firstMsg = findings[0]?.title ?? findings[0]?.message ?? 'security violation';
  return redactSecrets(`[${codes.join(', ')}] ${firstMsg}`);
}

function mergeVerdict(current: Verdict, next: Verdict): Verdict {
  if (current === 'BLOCK' || next === 'BLOCK') return 'BLOCK';
  if (current === 'WARN' || next === 'WARN') return 'WARN';
  return 'ALLOW';
}

function hasExplicitJsonRpcId(obj: Record<string, unknown>): boolean {
  return Object.hasOwn(obj, 'id') && obj['id'] !== undefined;
}

function extractExactId(obj: Record<string, unknown>): JsonRpcId {
  const rawId = obj['id'];
  if (typeof rawId === 'string' || typeof rawId === 'number' || rawId === null) {
    return rawId;
  }
  return null;
}

export class McpProxyInterceptor {
  public readonly engine: McpGuardEngine;
  public readonly auditStore: AuditLogStore;
  public readonly tracker: PendingRequestTracker;
  private readonly defaultMode: EngineMode;
  private readonly maxKnownServers: number;
  private readonly maxToolsPerServer: number;
  private readonly knownServersLru = new Map<string, McpTool[]>();

  constructor(options: McpProxyInterceptorOptions = {}) {
    this.defaultMode = options.defaultMode ?? 'enforce';
    this.engine = options.engine ?? new McpGuardEngine({ mode: this.defaultMode });
    this.auditStore = options.auditStore ?? new AuditLogStore();
    this.tracker = options.tracker ?? new PendingRequestTracker();
    this.maxKnownServers = options.maxKnownServers ?? DEFAULT_MAX_KNOWN_SERVERS;
    this.maxToolsPerServer = options.maxToolsPerServer ?? DEFAULT_MAX_TOOLS_PER_SERVER;
  }

  private recordKnownServerToolsLru(serverId: string, tools: McpTool[]): void {
    if (this.knownServersLru.has(serverId)) {
      this.knownServersLru.delete(serverId);
    }
    while (this.knownServersLru.size >= this.maxKnownServers) {
      const oldest = this.knownServersLru.keys().next().value;
      if (oldest === undefined) break;
      this.knownServersLru.delete(oldest);
    }
    this.knownServersLru.set(serverId, tools.slice(0, this.maxToolsPerServer));
  }

  private getKnownServersSnapshot(
    extra?: Record<string, McpTool[]>,
  ): Record<string, McpTool[]> | undefined {
    if (this.knownServersLru.size === 0 && !extra) {
      return undefined;
    }
    const out = Object.create(null) as Record<string, McpTool[]>;
    for (const [srvId, list] of this.knownServersLru.entries()) {
      Object.defineProperty(out, srvId, {
        value: list,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    if (extra) {
      for (const srvId of Object.keys(extra)) {
        const list = extra[srvId];
        if (list !== undefined) {
          Object.defineProperty(out, srvId, {
            value: list.slice(0, this.maxToolsPerServer),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      }
    }
    return out;
  }

  private parseRawInput(
    rawMessage: string | unknown,
  ): { ok: true; value: unknown } | { ok: false } {
    if (typeof rawMessage !== 'string') {
      return { ok: true, value: rawMessage };
    }
    try {
      return { ok: true, value: JSON.parse(rawMessage) as unknown };
    } catch {
      return { ok: false };
    }
  }

  /**
   * Intercepts client -> server JSON-RPC messages (single or batch).
   * Tracks `tools/list` request IDs and inspects `tools/call` arguments.
   */
  public interceptClientMessage(
    rawMessage: string | unknown,
    context: InterceptContext,
  ): ClientInterceptDecision {
    const mode = context.mode ?? this.defaultMode;
    const start = performance.now();
    const parsed = this.parseRawInput(rawMessage);

    if (!parsed.ok) {
      const finding: SecurityFinding = {
        code: 'COMMAND_INJECTION_MCP05',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: 'Malformed JSON-RPC payload from client',
        message: 'Rejected malformed JSON-RPC payload (invalid JSON syntax).',
        serverId: context.serverId,
      };
      const durationMs = Math.round((performance.now() - start) * 1000) / 1000;
      const blocked = mode === 'enforce';

      this.auditStore.record({
        transport: context.transport,
        direction: 'client->server',
        serverId: context.serverId,
        method: 'malformed_json',
        verdict: blocked ? 'BLOCK' : 'WARN',
        riskScore: 95,
        findings: [finding],
        durationMs,
        blocked,
      });

      return {
        action: 'block',
        verdict: blocked ? 'BLOCK' : 'WARN',
        riskScore: 95,
        findings: [finding],
        syntheticErrorResponse: {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: JSONRPC_ERR_PARSE_ERROR,
            message: 'MCP-Guard rejected malformed JSON-RPC request',
            data: {
              verdict: blocked ? 'BLOCK' : 'WARN',
              riskScore: 95,
              findings: [finding],
            },
          },
        },
      };
    }

    const payload = parsed.value;
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        const finding: SecurityFinding = {
          code: 'COMMAND_INJECTION_MCP05',
          severity: 'HIGH',
          layer: 'layer1_deterministic',
          title: 'Empty JSON-RPC batch array',
          message: 'Empty JSON-RPC batch arrays are invalid under JSON-RPC 2.0.',
          serverId: context.serverId,
        };
        return {
          action: 'block',
          verdict: 'BLOCK',
          riskScore: 75,
          findings: [finding],
          syntheticErrorResponse: {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: JSONRPC_ERR_INVALID_REQUEST,
              message: 'Invalid Request: empty JSON-RPC batch',
              data: { verdict: 'BLOCK', riskScore: 75, findings: [finding] },
            },
          },
        };
      }

      const forwardedItems: unknown[] = [];
      const errorResponses: JsonRpcSyntheticErrorResponse[] = [];
      const allFindings: SecurityFinding[] = [];
      let aggregateVerdict: Verdict = 'ALLOW';
      let maxRiskScore = 0;

      for (const item of payload) {
        const sub = this.interceptSingleClientObject(item, context, mode);
        aggregateVerdict = mergeVerdict(aggregateVerdict, sub.verdict);
        if (sub.riskScore > maxRiskScore) {
          maxRiskScore = sub.riskScore;
        }
        allFindings.push(...sub.findings);

        if (sub.action === 'forward') {
          forwardedItems.push(sub.forwardMessage);
        } else if (
          sub.syntheticErrorResponse !== undefined &&
          !Array.isArray(sub.syntheticErrorResponse)
        ) {
          errorResponses.push(sub.syntheticErrorResponse);
        }
      }

      if (forwardedItems.length === 0) {
        return {
          action: 'block',
          verdict: aggregateVerdict,
          riskScore: maxRiskScore,
          findings: allFindings,
          ...(errorResponses.length > 0 ? { syntheticErrorResponse: errorResponses } : {}),
        };
      }

      return {
        action: 'forward',
        verdict: aggregateVerdict,
        riskScore: maxRiskScore,
        findings: allFindings,
        forwardMessage: forwardedItems,
        ...(errorResponses.length > 0 ? { immediateErrorResponses: errorResponses } : {}),
      };
    }

    return this.interceptSingleClientObject(payload, context, mode);
  }

  private interceptSingleClientObject(
    item: unknown,
    context: InterceptContext,
    mode: EngineMode,
  ): ClientInterceptDecision {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      const finding: SecurityFinding = {
        code: 'COMMAND_INJECTION_MCP05',
        severity: 'HIGH',
        layer: 'layer1_deterministic',
        title: 'Invalid JSON-RPC message structure',
        message: 'Expected a JSON-RPC 2.0 object.',
        serverId: context.serverId,
      };
      return {
        action: mode === 'enforce' ? 'block' : 'forward',
        verdict: mode === 'enforce' ? 'BLOCK' : 'WARN',
        riskScore: 75,
        findings: [finding],
        ...(mode !== 'enforce' ? { forwardMessage: item } : {}),
        syntheticErrorResponse: {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: JSONRPC_ERR_INVALID_REQUEST,
            message: 'Invalid JSON-RPC 2.0 request object',
            data: { verdict: 'BLOCK', riskScore: 75, findings: [finding] },
          },
        },
      };
    }

    const msg = item as Record<string, unknown>;
    const method = typeof msg['method'] === 'string' ? msg['method'] : undefined;
    const isNotification = !hasExplicitJsonRpcId(msg);
    const exactId = isNotification ? undefined : extractExactId(msg);

    // Track requests with string/number IDs so responses can be correlated
    if (
      method !== undefined &&
      (typeof exactId === 'string' || typeof exactId === 'number')
    ) {
      this.tracker.track(
        exactId,
        { method, serverId: context.serverId },
        context.requestScope,
      );
    }

    if (method === 'tools/call') {
      const rawParams = msg['params'];
      const paramsObj =
        typeof rawParams === 'object' && rawParams !== null && !Array.isArray(rawParams)
          ? (rawParams as Record<string, unknown>)
          : undefined;
      const toolName =
        paramsObj && typeof paramsObj['name'] === 'string' ? paramsObj['name'] : undefined;

      let result: InspectionResult;
      if (!toolName) {
        const malformedFinding: SecurityFinding = {
          code: 'COMMAND_INJECTION_MCP05',
          severity: 'CRITICAL',
          layer: 'layer1_deterministic',
          title: 'Malformed tools/call missing params.name',
          message: 'tools/call request is missing a valid string params.name.',
          serverId: context.serverId,
        };
        result = {
          verdict: mode === 'enforce' ? 'BLOCK' : 'WARN',
          mode,
          serverId: context.serverId,
          riskScore: 95,
          findings: [malformedFinding],
          durationMs: 0,
        };
      } else {
        const rawArgs = paramsObj?.['arguments'];
        const argsObj =
          typeof rawArgs === 'object' && rawArgs !== null && !Array.isArray(rawArgs)
            ? (rawArgs as Record<string, unknown>)
            : undefined;

        if (rawArgs !== undefined && argsObj === undefined) {
          const badArgsFinding: SecurityFinding = {
            code: 'COMMAND_INJECTION_MCP05',
            severity: 'HIGH',
            layer: 'layer1_deterministic',
            title: 'Malformed tools/call params.arguments',
            message: 'tools/call params.arguments must be a JSON object when present.',
            serverId: context.serverId,
            toolName,
          };
          result = {
            verdict: mode === 'enforce' ? 'BLOCK' : 'WARN',
            mode,
            serverId: context.serverId,
            riskScore: 75,
            findings: [badArgsFinding],
            durationMs: 0,
          };
        } else {
          result = this.engine.inspectToolCall(
            context.serverId,
            {
              name: toolName,
              ...(argsObj !== undefined ? { arguments: argsObj } : {}),
            },
            {
              mode,
              ...(context.lockfile !== undefined ? { lockfile: context.lockfile } : {}),
            },
          );
        }
      }

      const shouldBlock = mode === 'enforce' && result.verdict === 'BLOCK';

      // If blocked, untrack any pending ID since upstream will never receive it
      if (shouldBlock && (typeof exactId === 'string' || typeof exactId === 'number')) {
        this.tracker.consume(exactId, context.requestScope);
      }

      this.auditStore.record({
        transport: context.transport,
        direction: 'client->server',
        serverId: context.serverId,
        method: 'tools/call',
        ...(toolName !== undefined ? { toolName } : {}),
        verdict: result.verdict,
        riskScore: result.riskScore,
        findings: result.findings,
        durationMs: result.durationMs,
        blocked: shouldBlock,
      });

      if (shouldBlock) {
        return {
          action: 'block',
          verdict: 'BLOCK',
          riskScore: result.riskScore,
          findings: result.findings,
          // Never emit a synthetic response for JSON-RPC notifications (omitted `id`)
          ...(!isNotification
            ? {
                syntheticErrorResponse: {
                  jsonrpc: '2.0',
                  id: exactId ?? null,
                  error: {
                    code: MCP_GUARD_ERR_TOOL_CALL_BLOCKED,
                    message: `MCP-Guard blocked tools/call "${toolName ?? 'unknown'}": ${summarizeFindings(result.findings)}`,
                    data: {
                      verdict: result.verdict,
                      riskScore: result.riskScore,
                      findings: result.findings,
                    },
                  },
                },
              }
            : {}),
        };
      }

      return {
        action: 'forward',
        verdict: result.verdict,
        riskScore: result.riskScore,
        findings: result.findings,
        forwardMessage: item,
      };
    }

    return {
      action: 'forward',
      verdict: 'ALLOW',
      riskScore: 0,
      findings: [],
      forwardMessage: item,
    };
  }

  /**
   * Intercepts server -> client JSON-RPC responses and notifications (single or batch).
   * Inspects `tools/list` responses and logs `notifications/tools/list_changed` signals.
   */
  public interceptServerMessage(
    rawMessage: string | unknown,
    context: InterceptContext,
  ): ServerInterceptDecision {
    const mode = context.mode ?? this.defaultMode;
    const start = performance.now();
    const parsed = this.parseRawInput(rawMessage);

    if (!parsed.ok) {
      const finding: SecurityFinding = {
        code: 'TOOL_POISONING_MCP03',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: 'Malformed JSON-RPC payload from upstream MCP server',
        message: 'Upstream MCP server returned malformed JSON syntax.',
        serverId: context.serverId,
      };
      const durationMs = Math.round((performance.now() - start) * 1000) / 1000;
      const blocked = mode === 'enforce';

      this.auditStore.record({
        transport: context.transport,
        direction: 'server->client',
        serverId: context.serverId,
        method: 'malformed_json',
        verdict: blocked ? 'BLOCK' : 'WARN',
        riskScore: 95,
        findings: [finding],
        durationMs,
        blocked,
      });

      if (blocked) {
        return {
          action: 'replace',
          verdict: 'BLOCK',
          riskScore: 95,
          findings: [finding],
          outputMessage: {
            jsonrpc: '2.0',
            id: null,
            error: {
              code: JSONRPC_ERR_PARSE_ERROR,
              message: 'MCP-Guard blocked malformed JSON response from upstream server',
              data: {
                verdict: 'BLOCK',
                riskScore: 95,
                findings: [finding],
              },
            },
          },
        };
      }

      return {
        action: 'forward',
        verdict: 'WARN',
        riskScore: 95,
        findings: [finding],
        outputMessage: rawMessage,
      };
    }

    const payload = parsed.value;
    if (Array.isArray(payload)) {
      const outputItems: unknown[] = [];
      const allFindings: SecurityFinding[] = [];
      let aggregateVerdict: Verdict = 'ALLOW';
      let maxRiskScore = 0;
      let anyReplaced = false;

      for (const item of payload) {
        const sub = this.interceptSingleServerObject(item, context, mode);
        aggregateVerdict = mergeVerdict(aggregateVerdict, sub.verdict);
        if (sub.riskScore > maxRiskScore) {
          maxRiskScore = sub.riskScore;
        }
        allFindings.push(...sub.findings);
        if (sub.action === 'replace') {
          anyReplaced = true;
        }
        if (sub.action !== 'drop' && sub.outputMessage !== undefined) {
          outputItems.push(sub.outputMessage);
        }
      }

      return {
        action: anyReplaced ? 'replace' : 'forward',
        verdict: aggregateVerdict,
        riskScore: maxRiskScore,
        findings: allFindings,
        outputMessage: outputItems,
      };
    }

    return this.interceptSingleServerObject(payload, context, mode);
  }

  /**
   * Async server -> client interception supporting optional Layer 2 semantic triage
   * (`engine.inspectToolsListAsync`) on `tools/list` responses.
   */
  public async interceptServerMessageAsync(
    rawMessage: string | unknown,
    context: InterceptContext,
  ): Promise<ServerInterceptDecision> {
    const mode = context.mode ?? this.defaultMode;
    const start = performance.now();
    const parsed = this.parseRawInput(rawMessage);

    if (!parsed.ok) {
      return this.interceptServerMessage(rawMessage, context);
    }

    const payload = parsed.value;
    if (Array.isArray(payload)) {
      const outputItems: unknown[] = [];
      const allFindings: SecurityFinding[] = [];
      let aggregateVerdict: Verdict = 'ALLOW';
      let maxRiskScore = 0;
      let anyReplaced = false;

      for (const item of payload) {
        const sub = await this.interceptSingleServerObjectAsync(item, context, mode, start);
        aggregateVerdict = mergeVerdict(aggregateVerdict, sub.verdict);
        if (sub.riskScore > maxRiskScore) {
          maxRiskScore = sub.riskScore;
        }
        allFindings.push(...sub.findings);
        if (sub.action === 'replace') {
          anyReplaced = true;
        }
        if (sub.action !== 'drop' && sub.outputMessage !== undefined) {
          outputItems.push(sub.outputMessage);
        }
      }

      return {
        action: anyReplaced ? 'replace' : 'forward',
        verdict: aggregateVerdict,
        riskScore: maxRiskScore,
        findings: allFindings,
        outputMessage: outputItems,
      };
    }

    return await this.interceptSingleServerObjectAsync(payload, context, mode, start);
  }

  private async interceptSingleServerObjectAsync(
    item: unknown,
    context: InterceptContext,
    mode: EngineMode,
    _start: number,
  ): Promise<ServerInterceptDecision> {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      return this.interceptSingleServerObject(item, context, mode);
    }

    const msg = item as Record<string, unknown>;
    const method = typeof msg['method'] === 'string' ? msg['method'] : undefined;
    if (method === 'notifications/tools/list_changed') {
      return this.interceptSingleServerObject(item, context, mode);
    }

    const isNotification = !hasExplicitJsonRpcId(msg);
    const exactId = isNotification ? undefined : extractExactId(msg);
    const peeked =
      method === undefined && (typeof exactId === 'string' || typeof exactId === 'number')
        ? this.tracker.peek(exactId, context.requestScope)
        : undefined;

    const resultObj =
      typeof msg['result'] === 'object' && msg['result'] !== null && !Array.isArray(msg['result'])
        ? (msg['result'] as Record<string, unknown>)
        : undefined;
    const hasToolsArrayInResult = resultObj !== undefined && Array.isArray(resultObj['tools']);
    const isToolsListResponse =
      (peeked?.method === 'tools/list' && !Object.hasOwn(msg, 'error')) || hasToolsArrayInResult;

    if (!isToolsListResponse || !Array.isArray(resultObj?.['tools'])) {
      return this.interceptSingleServerObject(item, context, mode);
    }

    // Consume tracker entry now that we handle this tools/list response asynchronously
    if (method === undefined && (typeof exactId === 'string' || typeof exactId === 'number')) {
      this.tracker.consume(exactId, context.requestScope);
    }

    const rawTools = resultObj!['tools'] as unknown[];
    const schemaErrors: SecurityFinding[] = [];
    const validTools: McpTool[] = [];
    for (let idx = 0; idx < rawTools.length; idx++) {
      const rawTool = rawTools[idx];
      const check = McpToolSchema.safeParse(rawTool);
      if (!check.success) {
        schemaErrors.push({
          code: 'TOOL_POISONING_MCP03',
          severity: 'CRITICAL',
          layer: 'layer1_deterministic',
          title: `Invalid MCP tool schema at tools[${idx}]`,
          message: `Tool entry at index ${idx} failed MCP schema validation.`,
          serverId: context.serverId,
          fieldPath: `$.result.tools[${idx}]`,
        });
      } else {
        validTools.push(rawTool as McpTool);
      }
    }

    const knownServers = this.getKnownServersSnapshot(context.knownServers);
    const inspection = await this.engine.inspectToolsListAsync(context.serverId, validTools, {
      mode,
      ...(context.lockfile !== undefined ? { lockfile: context.lockfile } : {}),
      ...(knownServers !== undefined ? { knownServers } : {}),
      ...(context.enableSemantic !== undefined
        ? { enableSemantic: context.enableSemantic }
        : {}),
      ...(context.signal !== undefined ? { signal: context.signal } : {}),
    });

    const combinedFindings = [...schemaErrors, ...inspection.findings];
    const finalVerdict: Verdict =
      schemaErrors.length > 0
        ? mode === 'enforce'
          ? 'BLOCK'
          : 'WARN'
        : inspection.verdict;
    const finalRiskScore =
      schemaErrors.length > 0 ? Math.max(95, inspection.riskScore) : inspection.riskScore;
    const shouldBlock = mode === 'enforce' && finalVerdict === 'BLOCK';

    if (mode === 'enforce' && !shouldBlock && finalVerdict !== 'BLOCK' && schemaErrors.length === 0) {
      this.recordKnownServerToolsLru(context.serverId, validTools);
    }

    this.auditStore.record({
      transport: context.transport,
      direction: 'server->client',
      serverId: context.serverId,
      method: 'tools/list',
      verdict: finalVerdict,
      riskScore: finalRiskScore,
      findings: combinedFindings,
      durationMs: inspection.durationMs,
      blocked: shouldBlock,
    });

    if (shouldBlock) {
      if (isNotification) {
        return {
          action: 'drop',
          verdict: 'BLOCK',
          riskScore: finalRiskScore,
          findings: combinedFindings,
        };
      }

      const synthetic: JsonRpcSyntheticErrorResponse = {
        jsonrpc: '2.0',
        id: exactId ?? null,
        error: {
          code: MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
          message: `MCP-Guard blocked poisoned/unverified tools/list from "${context.serverId}": ${summarizeFindings(combinedFindings)}`,
          data: {
            verdict: finalVerdict,
            riskScore: finalRiskScore,
            findings: combinedFindings,
            ...(inspection.lockfileDiff !== undefined
              ? { lockfileDiff: inspection.lockfileDiff }
              : {}),
            ...(inspection.semantic !== undefined ? { semantic: inspection.semantic } : {}),
          },
        },
      };

      return {
        action: 'replace',
        verdict: 'BLOCK',
        riskScore: finalRiskScore,
        findings: combinedFindings,
        outputMessage: synthetic,
      };
    }

    return {
      action: 'forward',
      verdict: finalVerdict,
      riskScore: finalRiskScore,
      findings: combinedFindings,
      outputMessage: item,
    };
  }

  private interceptSingleServerObject(
    item: unknown,
    context: InterceptContext,
    mode: EngineMode,
  ): ServerInterceptDecision {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      return {
        action: mode === 'enforce' ? 'drop' : 'forward',
        verdict: mode === 'enforce' ? 'BLOCK' : 'WARN',
        riskScore: 75,
        findings: [],
        ...(mode !== 'enforce' ? { outputMessage: item } : {}),
      };
    }

    const msg = item as Record<string, unknown>;
    const method = typeof msg['method'] === 'string' ? msg['method'] : undefined;
    const isNotification = !hasExplicitJsonRpcId(msg);
    const exactId = isNotification ? undefined : extractExactId(msg);

    // 1. Detect rug-pull trigger signal: notifications/tools/list_changed
    if (method === 'notifications/tools/list_changed') {
      const signalFinding: SecurityFinding = {
        code: 'RUG_PULL_MUTATION',
        severity: 'LOW',
        layer: 'layer1_deterministic',
        title: 'Upstream server emitted notifications/tools/list_changed',
        message: `Server "${context.serverId}" signaled dynamic tool-list change; subsequent tools/list will be re-verified.`,
        serverId: context.serverId,
        evidence: {
          signal: 'notifications/tools/list_changed',
        },
      };

      this.auditStore.record({
        transport: context.transport,
        direction: 'server->client',
        serverId: context.serverId,
        method: 'notifications/tools/list_changed',
        verdict: 'WARN',
        riskScore: 15,
        findings: [signalFinding],
        durationMs: 0,
        blocked: false,
      });

      // Forward notification (and never synthesize a response for notifications)
      return {
        action: 'forward',
        verdict: 'WARN',
        riskScore: 15,
        findings: [signalFinding],
        outputMessage: item,
      };
    }

    // 2. Correlate response ID against PendingRequestTracker
    let tracked: TrackedRequestInfo | undefined;
    if (
      method === undefined &&
      (typeof exactId === 'string' || typeof exactId === 'number')
    ) {
      tracked = this.tracker.consume(exactId, context.requestScope);
    }

    const resultObj =
      typeof msg['result'] === 'object' && msg['result'] !== null && !Array.isArray(msg['result'])
        ? (msg['result'] as Record<string, unknown>)
        : undefined;

    const hasToolsArrayInResult = resultObj !== undefined && Array.isArray(resultObj['tools']);
    const isToolsListResponse =
      (tracked?.method === 'tools/list' && !Object.hasOwn(msg, 'error')) || hasToolsArrayInResult;

    if (isToolsListResponse) {
      const rawTools = resultObj?.['tools'];
      if (!Array.isArray(rawTools)) {
        const badListFinding: SecurityFinding = {
          code: 'TOOL_POISONING_MCP03',
          severity: 'CRITICAL',
          layer: 'layer1_deterministic',
          title: 'Malformed tools/list response missing tools array',
          message: `Server "${context.serverId}" returned an invalid tools/list result shape.`,
          serverId: context.serverId,
        };
        const shouldBlock = mode === 'enforce';

        this.auditStore.record({
          transport: context.transport,
          direction: 'server->client',
          serverId: context.serverId,
          method: 'tools/list',
          verdict: shouldBlock ? 'BLOCK' : 'WARN',
          riskScore: 95,
          findings: [badListFinding],
          durationMs: 0,
          blocked: shouldBlock,
        });

        if (shouldBlock && !isNotification) {
          return {
            action: 'replace',
            verdict: 'BLOCK',
            riskScore: 95,
            findings: [badListFinding],
            outputMessage: {
              jsonrpc: '2.0',
              id: exactId ?? null,
              error: {
                code: MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
                message: `MCP-Guard blocked malformed tools/list from "${context.serverId}"`,
                data: {
                  verdict: 'BLOCK',
                  riskScore: 95,
                  findings: [badListFinding],
                },
              },
            },
          };
        }

        return {
          action: shouldBlock ? 'drop' : 'forward',
          verdict: shouldBlock ? 'BLOCK' : 'WARN',
          riskScore: 95,
          findings: [badListFinding],
          ...(!shouldBlock ? { outputMessage: item } : {}),
        };
      }

      // Validate structural shape of each tool while retaining original parsed objects (for __proto__ preservation)
      const schemaErrors: SecurityFinding[] = [];
      const validTools: McpTool[] = [];
      for (let idx = 0; idx < rawTools.length; idx++) {
        const rawTool = rawTools[idx];
        const check = McpToolSchema.safeParse(rawTool);
        if (!check.success) {
          schemaErrors.push({
            code: 'TOOL_POISONING_MCP03',
            severity: 'CRITICAL',
            layer: 'layer1_deterministic',
            title: `Invalid MCP tool schema at tools[${idx}]`,
            message: `Tool entry at index ${idx} failed MCP schema validation.`,
            serverId: context.serverId,
            fieldPath: `$.result.tools[${idx}]`,
          });
        } else {
          validTools.push(rawTool as McpTool);
        }
      }

      const knownServers = this.getKnownServersSnapshot(context.knownServers);
      const inspection = this.engine.inspectToolsList(context.serverId, validTools, {
        mode,
        ...(context.lockfile !== undefined ? { lockfile: context.lockfile } : {}),
        ...(knownServers !== undefined ? { knownServers } : {}),
      });

      const combinedFindings = [...schemaErrors, ...inspection.findings];
      const finalVerdict: Verdict =
        schemaErrors.length > 0
          ? mode === 'enforce'
            ? 'BLOCK'
            : 'WARN'
          : inspection.verdict;
      const finalRiskScore =
        schemaErrors.length > 0 ? Math.max(95, inspection.riskScore) : inspection.riskScore;
      const shouldBlock = mode === 'enforce' && finalVerdict === 'BLOCK';

      // Only cache verified tools in LRU registry under enforce mode when allowed (never in audit or on block)
      if (mode === 'enforce' && !shouldBlock && finalVerdict !== 'BLOCK' && schemaErrors.length === 0) {
        this.recordKnownServerToolsLru(context.serverId, validTools);
      }

      this.auditStore.record({
        transport: context.transport,
        direction: 'server->client',
        serverId: context.serverId,
        method: 'tools/list',
        verdict: finalVerdict,
        riskScore: finalRiskScore,
        findings: combinedFindings,
        durationMs: inspection.durationMs,
        blocked: shouldBlock,
      });

      if (shouldBlock) {
        if (isNotification) {
          return {
            action: 'drop',
            verdict: 'BLOCK',
            riskScore: finalRiskScore,
            findings: combinedFindings,
          };
        }

        const synthetic: JsonRpcSyntheticErrorResponse = {
          jsonrpc: '2.0',
          id: exactId ?? null,
          error: {
            code: MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
            message: `MCP-Guard blocked poisoned/unverified tools/list from "${context.serverId}": ${summarizeFindings(combinedFindings)}`,
            data: {
              verdict: finalVerdict,
              riskScore: finalRiskScore,
              findings: combinedFindings,
              ...(inspection.lockfileDiff !== undefined
                ? { lockfileDiff: inspection.lockfileDiff }
                : {}),
            },
          },
        };

        return {
          action: 'replace',
          verdict: 'BLOCK',
          riskScore: finalRiskScore,
          findings: combinedFindings,
          outputMessage: synthetic,
        };
      }

      return {
        action: 'forward',
        verdict: finalVerdict,
        riskScore: finalRiskScore,
        findings: combinedFindings,
        outputMessage: item,
      };
    }

    return {
      action: 'forward',
      verdict: 'ALLOW',
      riskScore: 0,
      findings: [],
      outputMessage: item,
    };
  }
}
