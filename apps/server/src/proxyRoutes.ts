import { randomUUID } from 'node:crypto';
import {
  DEFAULT_SEMANTIC_BUDGET_MS,
  McpLockfileV1Schema,
  McpToolSchema,
  ToolsCallRequestSchema,
  mergeSemanticStatus,
  semanticObservationScope,
  type AuditLogStore,
  type EngineMode,
  type InspectionResult,
  type McpGuardEngine,
  type McpLockfileV1,
  type McpProxyInterceptor,
  type McpTool,
  type SemanticObservation,
  type SemanticStatusLabel,
  type ToolCallInput,
  type Verdict,
} from '@mcp-guard/core';
import { Hono } from 'hono';
import {
  DEFAULT_MAX_REQUEST_BODY_BYTES,
  DEFAULT_MAX_UPSTREAM_BODY_BYTES,
  readBoundedBodyText,
} from './bodyLimit.js';
import { decodeInspectBody } from './inspectEnvelope.js';
import { createInspectedSseStream, primeReadableStream } from './sseParser.js';
import {
  DEFAULT_UPSTREAM_TIMEOUT_MS,
  SsrfBlockedError,
  fetchUpstreamSafe,
  validateUpstreamUrl,
  type DnsLookupAllFn,
} from './ssrfGuard.js';

export interface ProxyRoutesConfig {
  engine: McpGuardEngine;
  auditStore: AuditLogStore;
  interceptor: McpProxyInterceptor;
  allowLocalhost?: boolean;
  allowModeOverride?: boolean;
  allowCustomServerId?: boolean;
  lookupAll?: DnsLookupAllFn;
  lockfile?: McpLockfileV1;
  defaultMode?: EngineMode;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  /** Token bucket guarding `/api/inspect` (default: 30 requests per minute, burst 30). */
  inspectRateLimit?: { capacity?: number; refillPerMinute?: number; now?: () => number };
  /** Max wait for the first inspected SSE event before flushing headers (default 6000 ms). */
  ssePrimeTimeoutMs?: number;
}

export const SEMANTIC_STATUS_HEADER = 'x-mcp-guard-semantic';
export const DEFAULT_INSPECT_RATE_LIMIT_PER_MINUTE = 30;
export const DEFAULT_SSE_PRIME_TIMEOUT_MS = DEFAULT_SEMANTIC_BUDGET_MS + 1_000;

/**
 * Process-wide token bucket. `/api/inspect` is unauthenticated and every call can spend
 * third-party LLM quota, so the limit is global (it protects the shared provider quota),
 * not per client.
 */
export class TokenBucket {
  private tokens: number;
  private lastRefill: number;
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private readonly now: () => number;

  constructor(capacity: number, refillPerMinute: number, now: () => number = Date.now) {
    this.capacity = Math.max(1, capacity);
    this.refillPerMs = Math.max(0, refillPerMinute) / 60_000;
    this.now = now;
    this.tokens = this.capacity;
    this.lastRefill = now();
  }

  /** Takes one token; returns 0 on success or the seconds to wait before retrying. */
  public tryTake(): number {
    const now = this.now();
    this.tokens = Math.min(this.capacity, this.tokens + (now - this.lastRefill) * this.refillPerMs);
    this.lastRefill = now;
    if (this.tokens >= 1) {
      this.tokens -= 1;
      return 0;
    }
    if (this.refillPerMs === 0) {
      return 60;
    }
    return Math.max(1, Math.ceil((1 - this.tokens) / this.refillPerMs / 1000));
  }
}

/** Collects Layer 2 outcomes for one HTTP exchange. */
function createSemanticCollector(): {
  observe: (observation: SemanticObservation) => void;
  status: () => SemanticStatusLabel;
} {
  let status: SemanticStatusLabel = 'skipped';
  return {
    observe: (observation) => {
      status = mergeSemanticStatus(status, observation.status);
    },
    status: () => status,
  };
}

function mergeVerdict(a: Verdict, b: Verdict): Verdict {
  if (a === 'BLOCK' || b === 'BLOCK') return 'BLOCK';
  if (a === 'WARN' || b === 'WARN') return 'WARN';
  return 'ALLOW';
}

function parseOptionalMode(raw: string | undefined): EngineMode | null {
  if (raw === undefined || raw.trim() === '') {
    return null;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'enforce' || normalized === 'audit') {
    return normalized;
  }
  throw new Error(`Invalid mode "${raw}" (expected "enforce" or "audit")`);
}

function validateToolsArray(raw: unknown): McpTool[] | null {
  if (!Array.isArray(raw)) {
    return null;
  }
  for (const item of raw) {
    if (!McpToolSchema.safeParse(item).success) {
      return null;
    }
  }
  // Preserve original parsed objects so own `__proto__` keys are retained
  return raw as McpTool[];
}

type DirectInspectPayload =
  | { kind: 'tools_list'; tools: McpTool[] }
  | { kind: 'tool_call'; toolCall: ToolCallInput };

function parseInspectPayload(rawPayload: unknown): DirectInspectPayload {
  const directArray = validateToolsArray(rawPayload);
  if (directArray !== null) {
    return { kind: 'tools_list', tools: directArray };
  }

  if (typeof rawPayload !== 'object' || rawPayload === null) {
    throw new Error('payload must be a tools array, tools/list object, or tools/call object');
  }

  const obj = rawPayload as Record<string, unknown>;

  if (obj['method'] === 'tools/call') {
    if (ToolsCallRequestSchema.safeParse(obj).success) {
      return { kind: 'tool_call', toolCall: obj as unknown as ToolCallInput };
    }
    const params = obj['params'];
    if (
      typeof params === 'object' &&
      params !== null &&
      !Array.isArray(params) &&
      typeof (params as Record<string, unknown>)['name'] === 'string'
    ) {
      return { kind: 'tool_call', toolCall: params as ToolCallInput };
    }
  }

  if (typeof obj['result'] === 'object' && obj['result'] !== null) {
    const resultTools = validateToolsArray((obj['result'] as Record<string, unknown>)['tools']);
    if (resultTools !== null) {
      return { kind: 'tools_list', tools: resultTools };
    }
  }

  if ('tools' in obj) {
    const tools = validateToolsArray(obj['tools']);
    if (tools !== null) {
      return { kind: 'tools_list', tools };
    }
  }

  if ('inputSchema' in obj && McpToolSchema.safeParse(obj).success) {
    return { kind: 'tools_list', tools: [obj as McpTool] };
  }

  if (
    typeof obj['name'] === 'string' &&
    obj['name'].length > 0 &&
    !('inputSchema' in obj) &&
    (obj['arguments'] === undefined ||
      (typeof obj['arguments'] === 'object' &&
        obj['arguments'] !== null &&
        !Array.isArray(obj['arguments'])))
  ) {
    return { kind: 'tool_call', toolCall: obj as unknown as ToolCallInput };
  }

  throw new Error(
    'Unrecognized payload shape: expected MCP tools/list response, tool array, or tools/call request',
  );
}

function resolveSafeServerId(
  requestedHeader: string | undefined,
  validatedTarget: URL,
  allowCustomServerId: boolean,
  lockfile: McpLockfileV1 | undefined,
): string {
  const candidate = requestedHeader?.trim();
  if (!candidate) {
    return validatedTarget.origin;
  }
  if (allowCustomServerId) {
    return candidate;
  }
  // Allow explicit serverId only when it matches an entry in the lockfile allowlist
  // whose pinned URL (if configured) has the same origin as validatedTarget.
  if (lockfile && Object.hasOwn(lockfile.servers, candidate)) {
    const pinned = lockfile.servers[candidate];
    if (pinned?.url) {
      try {
        if (new URL(pinned.url).origin === validatedTarget.origin) {
          return candidate;
        }
      } catch {
        return validatedTarget.origin;
      }
    } else if (pinned) {
      return candidate;
    }
  }
  return validatedTarget.origin;
}

function prependSseFrames(
  prefixFrames: string,
  stream: ReadableStream<Uint8Array>,
): ReadableStream<Uint8Array> {
  if (!prefixFrames) {
    return stream;
  }
  const encoder = new TextEncoder();
  const reader = stream.getReader();
  let prefixSent = false;

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (!prefixSent) {
        prefixSent = true;
        controller.enqueue(encoder.encode(prefixFrames));
        return;
      }
      const { done, value } = await reader.read();
      if (done) {
        reader.releaseLock();
        controller.close();
        return;
      }
      controller.enqueue(value);
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } catch {
        // Ignore
      }
    },
  });
}

export function createProxyRoutes(config: ProxyRoutesConfig): Hono {
  const router = new Hono();
  const maxBodyBytes = config.maxBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES;
  const allowLocalhost = config.allowLocalhost ?? false;
  const allowModeOverride = config.allowModeOverride ?? false;
  const allowCustomServerId = config.allowCustomServerId ?? false;
  const upstreamTimeoutMs = config.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const defaultMode = config.defaultMode ?? 'enforce';
  const ssePrimeTimeoutMs = config.ssePrimeTimeoutMs ?? DEFAULT_SSE_PRIME_TIMEOUT_MS;
  const inspectBucket = new TokenBucket(
    config.inspectRateLimit?.capacity ?? DEFAULT_INSPECT_RATE_LIMIT_PER_MINUTE,
    config.inspectRateLimit?.refillPerMinute ?? DEFAULT_INSPECT_RATE_LIMIT_PER_MINUTE,
    config.inspectRateLimit?.now,
  );

  // Every proxy/inspect response states what Layer 2 did; default when nothing ran
  const ensureSemanticHeader = async (
    c: { res: Response },
    next: () => Promise<void>,
  ): Promise<void> => {
    await next();
    if (!c.res.headers.has(SEMANTIC_STATUS_HEADER)) {
      try {
        c.res.headers.set(SEMANTIC_STATUS_HEADER, 'skipped');
      } catch {
        // Immutable headers: leave as-is
      }
    }
  };
  router.use('/proxy/mcp', ensureSemanticHeader);
  router.use('/inspect', ensureSemanticHeader);

  // Streamable HTTP reverse proxy: POST / GET / DELETE /api/proxy/mcp
  router.all('/proxy/mcp', async (c) => {
    const method = c.req.method.toUpperCase();
    if (method !== 'POST' && method !== 'GET' && method !== 'DELETE') {
      return c.json({ error: `Method ${method} not allowed` }, 405);
    }

    const rawTarget = c.req.header('x-mcp-target')?.trim();
    if (!rawTarget) {
      return c.json({ error: 'Missing required x-mcp-target header' }, 400);
    }

    let requestedMode: EngineMode | null;
    try {
      requestedMode = parseOptionalMode(c.req.header('x-mcp-mode'));
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid x-mcp-mode' }, 400);
    }

    if (
      requestedMode === 'audit' &&
      defaultMode === 'enforce' &&
      !allowModeOverride
    ) {
      c.header('x-mcp-guard-verdict', 'BLOCK');
      return c.json(
        {
          error: 'Downgrading x-mcp-mode from enforce to audit is forbidden',
          code: 'MODE_DOWNGRADE_BLOCKED',
        },
        403,
      );
    }
    const mode: EngineMode = requestedMode ?? defaultMode;

    let validatedTarget: URL;
    try {
      validatedTarget = await validateUpstreamUrl(rawTarget, {
        allowLocalhost,
        ...(config.lookupAll !== undefined ? { lookupAll: config.lookupAll } : {}),
      });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        return c.json({ error: err.message, code: err.code }, 403);
      }
      return c.json({ error: 'Invalid upstream target URL' }, 400);
    }

    const serverId = resolveSafeServerId(
      c.req.header('x-mcp-server-id'),
      validatedTarget,
      allowCustomServerId,
      config.lockfile,
    );
    const requestScope = randomUUID();

    if (method === 'POST') {
      const bodyRead = await readBoundedBodyText(c.req.raw, maxBodyBytes);
      if (!bodyRead.ok) {
        return c.json(
          { error: 'Payload Too Large', maxBytes: bodyRead.maxBytes },
          413,
        );
      }

      const clientDecision = config.interceptor.interceptClientMessage(bodyRead.text, {
        serverId,
        transport: 'http',
        mode,
        requestScope,
        ...(config.lockfile !== undefined ? { lockfile: config.lockfile } : {}),
      });

      if (clientDecision.action === 'block') {
        c.header('x-mcp-guard-verdict', 'BLOCK');
        if (clientDecision.syntheticErrorResponse !== undefined) {
          return c.json(clientDecision.syntheticErrorResponse, 200);
        }
        return c.body(null, 202);
      }

      const forwardHeaders: Record<string, string> = {
        'content-type': 'application/json',
        accept: c.req.header('accept') || 'application/json, text/event-stream',
      };
      const incomingSessionId = c.req.header('mcp-session-id');
      if (incomingSessionId) {
        forwardHeaders['mcp-session-id'] = incomingSessionId;
      }

      let upstreamRes: Response;
      let targetUrl: URL;
      try {
        const fetched = await fetchUpstreamSafe(rawTarget, {
          method: 'POST',
          headers: forwardHeaders,
          body: JSON.stringify(clientDecision.forwardMessage),
          allowLocalhost,
          timeoutMs: upstreamTimeoutMs,
          signal: c.req.raw.signal,
          ...(config.lookupAll !== undefined ? { lookupAll: config.lookupAll } : {}),
        });
        upstreamRes = fetched.response;
        targetUrl = fetched.targetUrl;
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          c.header('x-mcp-guard-verdict', 'BLOCK');
          return c.json({ error: err.message, code: err.code }, 403);
        }
        const msg = err instanceof Error ? err.message : String(err);
        return c.json({ error: `Upstream MCP fetch failed: ${msg}` }, 502);
      }

      const upstreamSessionId = upstreamRes.headers.get('mcp-session-id');
      const upstreamContentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();

      if (upstreamContentType.includes('text/event-stream')) {
        if (!upstreamRes.body) {
          return c.json({ error: 'Upstream returned empty SSE stream' }, 502);
        }

        // Layer 1 + Layer 2 run per SSE event, in order, via the async interceptor
        const semantic = createSemanticCollector();
        let serverVerdict: Verdict = 'ALLOW';
        let firstEventInspected = false;
        const inspectedStream = createInspectedSseStream(
          upstreamRes.body,
          config.interceptor,
          {
            serverId,
            transport: 'http',
            mode,
            requestScope,
            signal: c.req.raw.signal,
            ...(config.lockfile !== undefined ? { lockfile: config.lockfile } : {}),
          },
          {
            targetUrl,
            allowLocalhost,
            onSemantic: semantic.observe,
            onDecision: (decision) => {
              firstEventInspected = true;
              serverVerdict = mergeVerdict(serverVerdict, decision.verdict);
            },
          },
        );

        // Read ahead to the first inspected event so the headers reflect it
        let sseStream: ReadableStream<Uint8Array>;
        try {
          sseStream = await primeReadableStream(
            inspectedStream,
            () => firstEventInspected,
            ssePrimeTimeoutMs,
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          c.header('x-mcp-guard-verdict', 'BLOCK');
          return c.json({ error: `Upstream SSE stream failed: ${msg}` }, 502);
        }

        const syntheticPrefix =
          clientDecision.immediateErrorResponses &&
          clientDecision.immediateErrorResponses.length > 0
            ? clientDecision.immediateErrorResponses
                .map((errObj) => `event: message\ndata: ${JSON.stringify(errObj)}\n\n`)
                .join('')
            : '';

        const outStream = syntheticPrefix
          ? prependSseFrames(syntheticPrefix, sseStream)
          : sseStream;

        const respHeaders = new Headers({
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache',
          'x-mcp-guard-verdict': mergeVerdict(clientDecision.verdict, serverVerdict),
          [SEMANTIC_STATUS_HEADER]: semantic.status(),
        });
        if (upstreamSessionId) {
          respHeaders.set('mcp-session-id', upstreamSessionId);
        }

        return new Response(outStream, {
          status: upstreamRes.status,
          headers: respHeaders,
        });
      }

      const upstreamBody = await readBoundedBodyText(
        upstreamRes,
        DEFAULT_MAX_UPSTREAM_BODY_BYTES,
      );
      if (!upstreamBody.ok) {
        c.header('x-mcp-guard-verdict', 'BLOCK');
        return c.json({ error: 'Upstream response exceeded safety size limit' }, 502);
      }

      if (upstreamSessionId) {
        c.header('mcp-session-id', upstreamSessionId);
      }

      if (upstreamBody.text.trim().length === 0) {
        c.header('x-mcp-guard-verdict', clientDecision.verdict);
        if (
          clientDecision.immediateErrorResponses &&
          clientDecision.immediateErrorResponses.length > 0
        ) {
          return c.json(clientDecision.immediateErrorResponses, 200);
        }
        return new Response(null, {
          status: upstreamRes.status,
          headers: c.res.headers,
        });
      }

      if (
        upstreamContentType.includes('application/json') ||
        (upstreamRes.status >= 200 && upstreamRes.status < 300)
      ) {
        const semantic = createSemanticCollector();
        const serverDecision = await semanticObservationScope.run(semantic.observe, () =>
          config.interceptor.interceptServerMessageAsync(upstreamBody.text, {
            serverId,
            transport: 'http',
            mode,
            requestScope,
            signal: c.req.raw.signal,
            ...(config.lockfile !== undefined ? { lockfile: config.lockfile } : {}),
          }),
        );

        const finalVerdict = mergeVerdict(clientDecision.verdict, serverDecision.verdict);
        c.header('x-mcp-guard-verdict', finalVerdict);
        c.header(SEMANTIC_STATUS_HEADER, semantic.status());

        // Fail-closed on malformed JSON from upstream in enforce mode
        const isParseFail =
          serverDecision.action === 'replace' &&
          typeof serverDecision.outputMessage === 'object' &&
          serverDecision.outputMessage !== null &&
          ((serverDecision.outputMessage as Record<string, unknown>)['error'] as Record<
            string,
            unknown
          > | undefined)?.['code'] === -32700;

        if (isParseFail) {
          return c.json(serverDecision.outputMessage, 502);
        }

        let finalPayload = serverDecision.outputMessage;
        if (
          clientDecision.immediateErrorResponses &&
          clientDecision.immediateErrorResponses.length > 0
        ) {
          finalPayload = Array.isArray(finalPayload)
            ? [...finalPayload, ...clientDecision.immediateErrorResponses]
            : [finalPayload, ...clientDecision.immediateErrorResponses];
        }

        const outStatus = serverDecision.action === 'replace' ? 200 : upstreamRes.status;
        return new Response(
          typeof finalPayload === 'string' ? finalPayload : JSON.stringify(finalPayload),
          {
            status: outStatus,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'x-mcp-guard-verdict': finalVerdict,
              [SEMANTIC_STATUS_HEADER]: semantic.status(),
              ...(upstreamSessionId ? { 'mcp-session-id': upstreamSessionId } : {}),
            },
          },
        );
      }

      c.header('x-mcp-guard-verdict', clientDecision.verdict);
      return new Response(upstreamBody.text, {
        status: upstreamRes.status,
        headers: {
          'content-type': upstreamRes.headers.get('content-type') ?? 'text/plain; charset=utf-8',
          'x-mcp-guard-verdict': clientDecision.verdict,
          [SEMANTIC_STATUS_HEADER]: 'skipped',
          ...(upstreamSessionId ? { 'mcp-session-id': upstreamSessionId } : {}),
        },
      });
    }

    // GET / DELETE passthrough for Streamable HTTP session lifecycle
    const passthroughHeaders: Record<string, string> = {
      accept: c.req.header('accept') || 'text/event-stream, application/json',
    };
    const sessionId = c.req.header('mcp-session-id');
    if (sessionId) {
      passthroughHeaders['mcp-session-id'] = sessionId;
    }

    let upstreamRes: Response;
    let targetUrl: URL;
    try {
      const fetched = await fetchUpstreamSafe(rawTarget, {
        method,
        headers: passthroughHeaders,
        allowLocalhost,
        timeoutMs: upstreamTimeoutMs,
        signal: c.req.raw.signal,
        ...(config.lookupAll !== undefined ? { lookupAll: config.lookupAll } : {}),
      });
      upstreamRes = fetched.response;
      targetUrl = fetched.targetUrl;
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        c.header('x-mcp-guard-verdict', 'BLOCK');
        return c.json({ error: err.message, code: err.code }, 403);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return c.json({ error: `Upstream MCP fetch failed: ${msg}` }, 502);
    }

    const upstreamSessionId = upstreamRes.headers.get('mcp-session-id');
    const upstreamContentType = (upstreamRes.headers.get('content-type') ?? '').toLowerCase();

    if (method === 'GET' && upstreamContentType.includes('text/event-stream') && upstreamRes.body) {
      // Long-lived stream: headers flush immediately; events still get Layer 1 + Layer 2
      const sseStream = createInspectedSseStream(
        upstreamRes.body,
        config.interceptor,
        {
          serverId,
          transport: 'http',
          mode,
          requestScope,
          signal: c.req.raw.signal,
          ...(config.lockfile !== undefined ? { lockfile: config.lockfile } : {}),
        },
        { targetUrl, allowLocalhost },
      );

      const respHeaders = new Headers({
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache',
        'x-mcp-guard-verdict': 'ALLOW',
        [SEMANTIC_STATUS_HEADER]: 'skipped',
      });
      if (upstreamSessionId) {
        respHeaders.set('mcp-session-id', upstreamSessionId);
      }

      return new Response(sseStream, {
        status: upstreamRes.status,
        headers: respHeaders,
      });
    }

    const passthroughBody = await readBoundedBodyText(
      upstreamRes,
      DEFAULT_MAX_UPSTREAM_BODY_BYTES,
    );
    if (!passthroughBody.ok) {
      return c.json({ error: 'Upstream response exceeded safety size limit' }, 502);
    }

    return new Response(passthroughBody.text || null, {
      status: upstreamRes.status,
      headers: {
        'x-mcp-guard-verdict': 'ALLOW',
        [SEMANTIC_STATUS_HEADER]: 'skipped',
        ...(upstreamRes.headers.get('content-type')
          ? { 'content-type': upstreamRes.headers.get('content-type')! }
          : {}),
        ...(upstreamSessionId ? { 'mcp-session-id': upstreamSessionId } : {}),
      },
    });
  });

  // Direct stateless/stateful inspection endpoint: POST /api/inspect
  router.post('/inspect', async (c) => {
    const retryAfterSec = inspectBucket.tryTake();
    if (retryAfterSec > 0) {
      c.header('retry-after', String(retryAfterSec));
      return c.json(
        {
          error: 'Too Many Requests: /api/inspect is limited to protect semantic provider quota',
          code: 'RATE_LIMITED',
          retryAfterSec,
        },
        429,
      );
    }

    const bodyRead = await readBoundedBodyText(c.req.raw, maxBodyBytes);
    if (!bodyRead.ok) {
      return c.json({ error: 'Payload Too Large', maxBytes: bodyRead.maxBytes }, 413);
    }

    // Raw `{ serverId, payload, ... }` or WAF-safe `{ encodedPayload: base64(JSON) }`.
    const decoded = decodeInspectBody(bodyRead.text, maxBodyBytes);
    if (!decoded.ok) {
      return decoded.status === 413
        ? c.json({ error: decoded.error, maxBytes: decoded.maxBytes }, 413)
        : c.json({ error: decoded.error }, 400);
    }

    const reqObj = decoded.body;
    if (!Object.hasOwn(reqObj, 'payload')) {
      return c.json({ error: 'Missing required "payload" property' }, 400);
    }

    const serverId =
      typeof reqObj['serverId'] === 'string' && reqObj['serverId'].trim().length > 0
        ? reqObj['serverId'].trim()
        : 'inspect';

    let mode: EngineMode;
    try {
      mode =
        typeof reqObj['mode'] === 'string'
          ? (parseOptionalMode(reqObj['mode']) ?? defaultMode)
          : defaultMode;
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : 'Invalid mode' }, 400);
    }

    let enableSemantic = true;
    if (reqObj['enableSemantic'] !== undefined) {
      if (typeof reqObj['enableSemantic'] !== 'boolean') {
        return c.json({ error: 'Invalid enableSemantic: expected boolean' }, 400);
      }
      enableSemantic = reqObj['enableSemantic'];
    }

    let lockfile = config.lockfile;
    if (reqObj['lockfile'] !== undefined) {
      const lockCheck = McpLockfileV1Schema.safeParse(reqObj['lockfile']);
      if (!lockCheck.success) {
        return c.json({ error: 'Invalid lockfile schema', details: lockCheck.error.issues }, 400);
      }
      lockfile = lockCheck.data;
    }

    let knownServers: Record<string, McpTool[]> | undefined;
    if (reqObj['registry'] !== undefined) {
      if (
        typeof reqObj['registry'] !== 'object' ||
        reqObj['registry'] === null ||
        Array.isArray(reqObj['registry'])
      ) {
        return c.json({ error: 'Invalid registry: expected Record<serverId, McpTool[]>' }, 400);
      }
      const regInput = reqObj['registry'] as Record<string, unknown>;
      const validatedReg = Object.create(null) as Record<string, McpTool[]>;
      for (const srvKey of Object.keys(regInput)) {
        const list = validateToolsArray(regInput[srvKey]);
        if (list === null) {
          return c.json({ error: `Invalid tools array in registry["${srvKey}"]` }, 400);
        }
        Object.defineProperty(validatedReg, srvKey, {
          value: list,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      knownServers = validatedReg;
    }

    let targetPayload: DirectInspectPayload;
    try {
      targetPayload = parseInspectPayload(reqObj['payload']);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : 'Unrecognized payload' },
        400,
      );
    }

    let result: InspectionResult;
    const semantic = createSemanticCollector();
    if (targetPayload.kind === 'tools_list') {
      const tools = targetPayload.tools;
      result = await semanticObservationScope.run(semantic.observe, () =>
        config.engine.inspectToolsListAsync(serverId, tools, {
          mode,
          enableSemantic,
          signal: c.req.raw.signal,
          ...(lockfile !== undefined ? { lockfile } : {}),
          ...(knownServers !== undefined ? { knownServers } : {}),
        }),
      );

      config.auditStore.record({
        transport: 'inspect',
        direction: 'server->client',
        serverId,
        method: 'tools/list',
        verdict: result.verdict,
        riskScore: result.riskScore,
        findings: result.findings,
        durationMs: result.durationMs,
        blocked: result.verdict === 'BLOCK',
      });
    } else {
      const toolName =
        'params' in targetPayload.toolCall
          ? targetPayload.toolCall.params.name
          : targetPayload.toolCall.name;

      result = config.engine.inspectToolCall(serverId, targetPayload.toolCall, {
        mode,
        ...(lockfile !== undefined ? { lockfile } : {}),
      });

      config.auditStore.record({
        transport: 'inspect',
        direction: 'client->server',
        serverId,
        method: 'tools/call',
        toolName,
        verdict: result.verdict,
        riskScore: result.riskScore,
        findings: result.findings,
        durationMs: result.durationMs,
        blocked: result.verdict === 'BLOCK',
      });
    }

    c.header('x-mcp-guard-verdict', result.verdict);
    c.header(SEMANTIC_STATUS_HEADER, semantic.status());
    return c.json(result, 200);
  });

  return router;
}
