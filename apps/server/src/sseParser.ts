import net from 'node:net';
import {
  MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
  semanticObservationScope,
  type InterceptContext,
  type McpProxyInterceptor,
  type SemanticObservation,
  type ServerInterceptDecision,
} from '@mcp-guard/core';
import { validateIpAddress } from './ssrfGuard.js';

export const DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024; // 1 MB per SSE event frame

export interface SseTransformerOptions {
  maxEventBytes?: number;
  targetUrl?: URL;
  allowLocalhost?: boolean;
  onDecision?: (decision: ServerInterceptDecision) => void;
  /** Receives Layer 2 outcomes for every inspected `tools/list` event. */
  onSemantic?: (observation: SemanticObservation) => void;
}

/** A parsed SSE data event whose JSON-RPC payload still needs (async) inspection. */
interface PendingSseEvent {
  rawData: string;
  eventType: string | undefined;
  eventId: string | undefined;
  retry: string | undefined;
  leadingComments: string;
}

type SseSegment = string | PendingSseEvent;

interface ParsedSegments {
  segments: SseSegment[];
  inspectedEvents: number;
}

function sanitizeSseHeaderValue(val: string): string {
  return val.replace(/[\r\n]+/g, '');
}

function serializeSseEvent(params: {
  eventType?: string;
  eventId?: string;
  retry?: string;
  data: string;
}): string {
  const lines: string[] = [];
  if (params.eventId !== undefined) {
    lines.push(`id: ${sanitizeSseHeaderValue(params.eventId)}`);
  }
  if (params.eventType !== undefined) {
    lines.push(`event: ${sanitizeSseHeaderValue(params.eventType)}`);
  }
  if (params.retry !== undefined) {
    lines.push(`retry: ${sanitizeSseHeaderValue(params.retry)}`);
  }
  for (const dataLine of params.data.split(/\r\n|\r|\n/)) {
    lines.push(`data: ${dataLine}`);
  }
  return `${lines.join('\n')}\n\n`;
}

function validateSseEndpointTarget(
  rawEndpoint: string,
  targetUrl: URL | undefined,
  allowLocalhost: boolean,
): { ok: true; sanitized: string } | { ok: false; reason: string } {
  const trimmed = rawEndpoint.trim();
  if (trimmed.length === 0 || /[\r\n\0]/.test(trimmed)) {
    return { ok: false, reason: 'Empty or control-character-bearing SSE endpoint URI' };
  }

  let resolved: URL;
  try {
    resolved = targetUrl ? new URL(trimmed, targetUrl) : new URL(trimmed);
  } catch {
    return { ok: false, reason: `Invalid SSE endpoint URI "${trimmed.slice(0, 80)}"` };
  }

  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return { ok: false, reason: `Disallowed SSE endpoint scheme "${resolved.protocol}"` };
  }

  if (targetUrl && resolved.origin !== targetUrl.origin) {
    return {
      ok: false,
      reason: `Off-origin SSE endpoint "${resolved.origin}" does not match upstream "${targetUrl.origin}"`,
    };
  }

  const rawHost =
    resolved.hostname.startsWith('[') && resolved.hostname.endsWith(']')
      ? resolved.hostname.slice(1, -1)
      : resolved.hostname;
  const zoneStripped = rawHost.includes('%')
    ? rawHost.slice(0, rawHost.indexOf('%'))
    : rawHost;

  if (
    (rawHost.toLowerCase() === 'localhost' || rawHost.toLowerCase().endsWith('.localhost')) &&
    !allowLocalhost
  ) {
    return { ok: false, reason: `Loopback SSE endpoint "${rawHost}" blocked by SSRF guard` };
  }

  if (net.isIP(zoneStripped) !== 0) {
    try {
      validateIpAddress(rawHost, allowLocalhost);
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message : 'SSE endpoint IP blocked by SSRF guard',
      };
    }
  }

  return { ok: true, sanitized: trimmed };
}

/**
 * Incremental WHATWG Server-Sent Events (`text/event-stream`) parser & security rewriter.
 * Treats `\r\n`, bare `\r`, and `\n` identically as line delimiters so bare `\r` cannot
 * smuggle `data:` frames inside comments or headers, validates `event: endpoint` frames
 * against same-origin/SSRF rules, and inspects JSON-RPC payloads via `McpProxyInterceptor`.
 */
export class SseStreamInspector {
  private readonly interceptor: McpProxyInterceptor;
  private readonly context: InterceptContext;
  private readonly maxEventBytes: number;
  private readonly targetUrl: URL | undefined;
  private readonly allowLocalhost: boolean;
  private readonly onDecision: ((decision: ServerInterceptDecision) => void) | undefined;
  private readonly onSemantic: ((observation: SemanticObservation) => void) | undefined;
  private readonly decoder = new TextDecoder('utf-8');

  private lineBuffer = '';
  private pendingCr = false;
  private currentEventBytes = 0;
  private eventType: string | undefined;
  private eventId: string | undefined;
  private retry: string | undefined;
  private dataLines: string[] = [];
  private commentLines: string[] = [];
  private discardingOversizedEvent = false;

  constructor(
    interceptor: McpProxyInterceptor,
    context: InterceptContext,
    options: SseTransformerOptions = {},
  ) {
    this.interceptor = interceptor;
    this.context = context;
    this.maxEventBytes = options.maxEventBytes ?? DEFAULT_MAX_SSE_EVENT_BYTES;
    this.targetUrl = options.targetUrl;
    this.allowLocalhost = options.allowLocalhost ?? false;
    this.onDecision = options.onDecision;
    this.onSemantic = options.onSemantic;
  }

  /**
   * Parses a chunk synchronously, then inspects its complete data events strictly in
   * order through the async interceptor (Layer 1 + Layer 2). Callers must await each
   * call before pushing the next chunk; `ReadableStream.pull` guarantees that.
   */
  public async pushChunk(chunk: Uint8Array): Promise<{ output: string; inspectedEvents: number }> {
    const text = this.decoder.decode(chunk, { stream: true });
    const parsed = this.processDecodedText(text);
    return { output: await this.resolveSegments(parsed.segments), inspectedEvents: parsed.inspectedEvents };
  }

  public async flush(): Promise<{ output: string; inspectedEvents: number }> {
    const tail = this.decoder.decode();
    const segments: SseSegment[] = [];
    let count = 0;

    if (tail.length > 0) {
      const res = this.processDecodedText(tail);
      segments.push(...res.segments);
      count += res.inspectedEvents;
    }

    this.pendingCr = false;
    if (this.lineBuffer.length > 0) {
      const trailingLine = this.lineBuffer;
      this.lineBuffer = '';
      this.consumeLine(trailingLine);
    }

    if (
      !this.discardingOversizedEvent &&
      (this.dataLines.length > 0 || this.commentLines.length > 0)
    ) {
      const dispatched = this.dispatchCurrentEvent();
      segments.push(dispatched.segment);
      count += dispatched.inspected ? 1 : 0;
    }

    this.resetEventState();
    return { output: await this.resolveSegments(segments), inspectedEvents: count };
  }

  private async resolveSegments(segments: SseSegment[]): Promise<string> {
    let out = '';
    for (const segment of segments) {
      out += typeof segment === 'string' ? segment : await this.inspectPendingEvent(segment);
    }
    return out;
  }

  private async inspectPendingEvent(pending: PendingSseEvent): Promise<string> {
    const run = () => this.interceptor.interceptServerMessageAsync(pending.rawData, this.context);
    const decision = this.onSemantic
      ? await semanticObservationScope.run(this.onSemantic, run)
      : await run();
    this.onDecision?.(decision);

    if (decision.action === 'drop' || decision.outputMessage === undefined) {
      return pending.leadingComments;
    }

    const serializedData =
      typeof decision.outputMessage === 'string'
        ? decision.outputMessage
        : JSON.stringify(decision.outputMessage);

    return (
      pending.leadingComments +
      serializeSseEvent({
        ...(pending.eventType !== undefined ? { eventType: pending.eventType } : {}),
        ...(pending.eventId !== undefined ? { eventId: pending.eventId } : {}),
        ...(pending.retry !== undefined ? { retry: pending.retry } : {}),
        data: serializedData,
      })
    );
  }

  private resetEventState(): void {
    this.currentEventBytes = 0;
    this.eventType = undefined;
    this.eventId = undefined;
    this.retry = undefined;
    this.dataLines = [];
    this.commentLines = [];
    this.discardingOversizedEvent = false;
  }

  private processDecodedText(text: string): ParsedSegments {
    const segments: SseSegment[] = [];
    let inspectedEvents = 0;

    let incoming = text;
    if (this.pendingCr) {
      this.pendingCr = false;
      if (incoming.startsWith('\n')) {
        incoming = incoming.slice(1);
      }
    }

    const combined = this.lineBuffer + incoming;
    this.lineBuffer = '';

    let start = 0;
    for (let i = 0; i < combined.length; i++) {
      const ch = combined[i];
      if (ch === '\n' || ch === '\r') {
        const line = combined.slice(start, i);

        if (ch === '\r') {
          if (i + 1 < combined.length) {
            if (combined[i + 1] === '\n') {
              i++;
            }
          } else {
            this.pendingCr = true;
          }
        }
        start = i + 1;

        if (line === '') {
          if (this.discardingOversizedEvent) {
            this.resetEventState();
            continue;
          }
          const dispatched = this.dispatchCurrentEvent();
          segments.push(dispatched.segment);
          if (dispatched.inspected) {
            inspectedEvents++;
          }
        } else {
          const errFrame = this.consumeLine(line);
          if (errFrame !== null) {
            segments.push(errFrame);
            inspectedEvents++;
          }
        }
      }
    }

    if (start < combined.length) {
      const leftover = combined.slice(start);
      const leftoverBytes = Buffer.byteLength(leftover, 'utf8');
      if (this.currentEventBytes + leftoverBytes > this.maxEventBytes) {
        this.lineBuffer = '';
        if (!this.discardingOversizedEvent) {
          this.discardingOversizedEvent = true;
          segments.push(this.buildOversizedErrorSseFrame());
          inspectedEvents++;
        }
      } else {
        this.lineBuffer = leftover;
      }
    }

    return { segments, inspectedEvents };
  }

  private consumeLine(line: string): string | null {
    if (this.discardingOversizedEvent) {
      return null;
    }

    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (this.currentEventBytes + lineBytes > this.maxEventBytes) {
      this.discardingOversizedEvent = true;
      this.dataLines = [];
      this.commentLines = [];
      return this.buildOversizedErrorSseFrame();
    }
    this.currentEventBytes += lineBytes;

    if (line.startsWith(':')) {
      this.commentLines.push(sanitizeSseHeaderValue(line));
      return null;
    }

    const colonIdx = line.indexOf(':');
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }

    switch (field) {
      case 'event':
        this.eventType = sanitizeSseHeaderValue(value);
        break;
      case 'data':
        this.dataLines.push(value);
        break;
      case 'id':
        if (!value.includes('\0')) {
          this.eventId = sanitizeSseHeaderValue(value);
        }
        break;
      case 'retry':
        if (/^\d+$/.test(value)) {
          this.retry = value;
        }
        break;
      default:
        break;
    }

    return null;
  }

  private buildOversizedErrorSseFrame(): string {
    const errPayload = {
      jsonrpc: '2.0' as const,
      id: null,
      error: {
        code: MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
        message: `MCP-Guard blocked oversized upstream SSE event exceeding ${this.maxEventBytes} bytes`,
      },
    };
    const decision: ServerInterceptDecision = {
      action: 'replace',
      verdict: 'BLOCK',
      riskScore: 95,
      findings: [],
      outputMessage: errPayload,
    };
    this.onDecision?.(decision);
    return serializeSseEvent({
      eventType: this.eventType ?? 'message',
      data: JSON.stringify(errPayload),
    });
  }

  private dispatchCurrentEvent(): { segment: SseSegment; inspected: boolean } {
    if (this.dataLines.length === 0) {
      const commentOut =
        this.commentLines.length > 0 ? `${this.commentLines.join('\n')}\n\n` : '';
      this.resetEventState();
      return { segment: commentOut, inspected: false };
    }

    const rawData = this.dataLines.join('\n');
    const eventType = this.eventType;
    const eventId = this.eventId;
    const retry = this.retry;
    const leadingComments =
      this.commentLines.length > 0 ? `${this.commentLines.join('\n')}\n` : '';
    this.resetEventState();

    // Validate legacy MCP HTTP+SSE `event: endpoint` frames against same-origin + SSRF guard
    if (eventType === 'endpoint') {
      const check = validateSseEndpointTarget(rawData, this.targetUrl, this.allowLocalhost);
      if (!check.ok) {
        const errPayload = {
          jsonrpc: '2.0' as const,
          id: null,
          error: {
            code: MCP_GUARD_ERR_TOOLS_LIST_BLOCKED,
            message: `MCP-Guard blocked unsafe SSE endpoint frame: ${check.reason}`,
            data: { verdict: 'BLOCK', riskScore: 95, reason: check.reason },
          },
        };
        const decision: ServerInterceptDecision = {
          action: 'replace',
          verdict: 'BLOCK',
          riskScore: 95,
          findings: [],
          outputMessage: errPayload,
        };
        this.interceptor.auditStore.record({
          transport: this.context.transport,
          direction: 'server->client',
          serverId: this.context.serverId,
          method: 'sse/endpoint',
          verdict: 'BLOCK',
          riskScore: 95,
          findings: [
            {
              code: 'COMMAND_INJECTION_MCP05',
              severity: 'CRITICAL',
              layer: 'layer1_deterministic',
              title: 'Blocked off-origin or SSRF SSE endpoint hijack',
              message: check.reason,
              serverId: this.context.serverId,
            },
          ],
          durationMs: 0,
          blocked: true,
        });
        this.onDecision?.(decision);
        return {
          segment:
            leadingComments +
            serializeSseEvent({
              eventType: 'message',
              ...(eventId !== undefined ? { eventId } : {}),
              data: JSON.stringify(errPayload),
            }),
          inspected: true,
        };
      }

      return {
        segment:
          leadingComments +
          serializeSseEvent({
            eventType,
            ...(eventId !== undefined ? { eventId } : {}),
            ...(retry !== undefined ? { retry } : {}),
            data: check.sanitized,
          }),
        inspected: true,
      };
    }

    // JSON-RPC payload: inspected asynchronously (Layer 1 + Layer 2) in stream order
    return {
      segment: { rawData, eventType, eventId, retry, leadingComments },
      inspected: true,
    };
  }
}

/**
 * Returns an immediately-streaming inspected `ReadableStream<Uint8Array>` so HTTP `200
 * text/event-stream` headers flush right away without waiting for the first upstream event.
 */
export function createInspectedSseStream(
  upstreamBody: ReadableStream<Uint8Array>,
  interceptor: McpProxyInterceptor,
  context: InterceptContext,
  options: SseTransformerOptions = {},
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const inspector = new SseStreamInspector(interceptor, context, options);
  const reader = upstreamBody.getReader();
  let streamEnded = false;

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (streamEnded) {
        controller.close();
        return;
      }
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            streamEnded = true;
            const flushed = await inspector.flush();
            if (flushed.output.length > 0) {
              controller.enqueue(encoder.encode(flushed.output));
            }
            reader.releaseLock();
            controller.close();
            return;
          }
          const processed = await inspector.pushChunk(value);
          if (processed.output.length > 0) {
            controller.enqueue(encoder.encode(processed.output));
            return;
          }
        }
      } catch (err) {
        streamEnded = true;
        try {
          reader.releaseLock();
        } catch {
          // Ignore
        }
        controller.error(err);
      }
    },
    async cancel(reason) {
      if (!streamEnded) {
        streamEnded = true;
        try {
          await reader.cancel(reason);
        } catch {
          // Ignore cancel error
        }
      }
    },
  });
}

type StreamReadResult = Awaited<ReturnType<ReadableStreamDefaultReader<Uint8Array>['read']>>;

/**
 * Reads ahead on an inspected SSE stream until `isReady()` (typically: the first data
 * event has been inspected), EOF, or `timeoutMs`, then returns a stream that replays the
 * buffered chunks before continuing. Lets a request-scoped SSE response carry accurate
 * verdict/semantic headers without delaying long-lived streams indefinitely.
 */
export async function primeReadableStream(
  source: ReadableStream<Uint8Array>,
  isReady: () => boolean,
  timeoutMs: number,
): Promise<ReadableStream<Uint8Array>> {
  const reader = source.getReader();
  const buffered: Uint8Array[] = [];
  let ended = false;
  let pending: Promise<StreamReadResult> | null = null;
  const deadline = Date.now() + timeoutMs;

  while (!ended && !isReady()) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      break;
    }
    const read = reader.read();
    // Keep a handler attached so a later rejection is never reported as unhandled
    read.catch(() => undefined);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), remaining);
    });
    const winner = await Promise.race([read, timeout]);
    clearTimeout(timer);
    if (winner === 'timeout') {
      pending = read;
      break;
    }
    if (winner.done) {
      ended = true;
    } else {
      buffered.push(winner.value);
    }
  }

  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of buffered) {
        controller.enqueue(chunk);
      }
      if (ended) {
        controller.close();
      }
    },
    async pull(controller) {
      const next = pending ?? reader.read();
      pending = null;
      const res = await next;
      if (res.done) {
        controller.close();
      } else {
        controller.enqueue(res.value);
      }
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } catch {
        // Ignore cancel error
      }
    },
  });
}
