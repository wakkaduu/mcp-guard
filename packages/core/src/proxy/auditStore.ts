import { randomUUID } from 'node:crypto';
import type { SecurityFinding, Verdict } from '../schemas/findings.js';

export const DEFAULT_AUDIT_MAX_ENTRIES = 500;
export const MAX_AUDIT_FINDINGS_PER_EVENT = 25;
export const MAX_AUDIT_FIELD_CHARS = 512;
export const MAX_AUDIT_EVENT_BYTES = 16_384;
const AUDIT_TRUNCATION_SUFFIX = '...[truncated]';

function truncateAuditStr(value: string, maxChars = MAX_AUDIT_FIELD_CHARS): string {
  if (value.length <= maxChars) {
    return value;
  }
  return `${value.slice(0, maxChars - AUDIT_TRUNCATION_SUFFIX.length)}${AUDIT_TRUNCATION_SUFFIX}`;
}

function sanitizeAuditValue(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') {
    return truncateAuditStr(value);
  }
  if (depth > 6 || value === null || value === undefined || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 25).map((item) => sanitizeAuditValue(item, depth + 1));
  }
  const src = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(src).slice(0, 25)) {
    out[truncateAuditStr(key, 128)] = sanitizeAuditValue(src[key], depth + 1);
  }
  return out;
}

function sanitizeAuditFinding(finding: SecurityFinding): SecurityFinding {
  return {
    ...finding,
    title: truncateAuditStr(finding.title, 256),
    message: truncateAuditStr(finding.message),
    ...(finding.fieldPath !== undefined
      ? { fieldPath: truncateAuditStr(finding.fieldPath, 256) }
      : {}),
    ...(finding.revealedText !== undefined
      ? { revealedText: truncateAuditStr(finding.revealedText) }
      : {}),
    ...(finding.codePoints !== undefined
      ? { codePoints: finding.codePoints.slice(0, 32) }
      : {}),
    ...(finding.evidence !== undefined
      ? { evidence: sanitizeAuditValue(finding.evidence) as Record<string, unknown> }
      : {}),
  };
}

function enforceEventByteCap(event: AuditEvent): AuditEvent {
  if (Buffer.byteLength(JSON.stringify(event), 'utf8') <= MAX_AUDIT_EVENT_BYTES) {
    return event;
  }
  // Pass 1: strip evidence objects while keeping finding summaries
  const strippedFindings = event.findings.map(({ evidence: _ev, ...rest }) => rest);
  const pass1: AuditEvent = { ...event, findings: strippedFindings };
  if (Buffer.byteLength(JSON.stringify(pass1), 'utf8') <= MAX_AUDIT_EVENT_BYTES) {
    return pass1;
  }
  // Pass 2: progressively reduce findings count until under byte budget
  const bounded = [...strippedFindings];
  while (bounded.length > 1) {
    bounded.pop();
    const candidate: AuditEvent = { ...pass1, findings: bounded };
    if (Buffer.byteLength(JSON.stringify(candidate), 'utf8') <= MAX_AUDIT_EVENT_BYTES) {
      return candidate;
    }
  }
  return { ...pass1, findings: bounded.slice(0, 1) };
}

export type AuditTransport = 'stdio' | 'http' | 'inspect';
export type AuditDirection = 'client->server' | 'server->client';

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

export interface AuditEventInput {
  id?: string;
  timestamp?: string;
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

export type AuditListener = (event: AuditEvent) => void;

export interface AuditLogStoreOptions {
  maxEntries?: number;
}

/**
 * Memory-bounded ring-buffer audit store (`maxEntries = 500` default) with
 * O(1) insertion/eviction and lightweight real-time SSE pub/sub.
 */
export class AuditLogStore {
  private readonly maxEntries: number;
  private buffer: Array<AuditEvent | undefined>;
  private head = 0; // next write slot
  private count = 0; // current buffered count (<= maxEntries)

  private totalCount = 0;
  private allowedCount = 0;
  private warnedCount = 0;
  private blockedCount = 0;
  private totalDurationMs = 0;

  private readonly listeners = new Set<AuditListener>();

  constructor(options: AuditLogStoreOptions = {}) {
    const cap = options.maxEntries ?? DEFAULT_AUDIT_MAX_ENTRIES;
    if (!Number.isInteger(cap) || cap < 1) {
      throw new Error(`maxEntries must be a positive integer (got ${String(cap)})`);
    }
    this.maxEntries = cap;
    this.buffer = new Array<AuditEvent | undefined>(cap);
  }

  public record(input: AuditEventInput): AuditEvent {
    const sanitizedFindings = input.findings
      .slice(0, MAX_AUDIT_FINDINGS_PER_EVENT)
      .map(sanitizeAuditFinding);

    const rawEvent: AuditEvent = {
      id: input.id ?? randomUUID(),
      timestamp: input.timestamp ?? new Date().toISOString(),
      transport: input.transport,
      direction: input.direction,
      serverId: truncateAuditStr(input.serverId, 256),
      method: truncateAuditStr(input.method, 128),
      ...(input.toolName !== undefined
        ? { toolName: truncateAuditStr(input.toolName, 128) }
        : {}),
      verdict: input.verdict,
      riskScore: input.riskScore,
      findings: sanitizedFindings,
      durationMs: Math.round(input.durationMs * 1000) / 1000,
      blocked: input.blocked,
    };

    const event = enforceEventByteCap(rawEvent);

    this.buffer[this.head] = event;
    this.head = (this.head + 1) % this.maxEntries;
    if (this.count < this.maxEntries) {
      this.count++;
    }

    this.totalCount++;
    this.totalDurationMs += event.durationMs;

    if (event.blocked || event.verdict === 'BLOCK') {
      this.blockedCount++;
    } else if (event.verdict === 'WARN') {
      this.warnedCount++;
    } else {
      this.allowedCount++;
    }

    for (const listener of Array.from(this.listeners)) {
      try {
        listener(event);
      } catch {
        // Isolate subscriber faults so proxy traffic is never disrupted
      }
    }

    return event;
  }

  /**
   * Returns buffered audit events ordered newest-first, optionally capped to `limit`.
   */
  public list(limit?: number): AuditEvent[] {
    const maxToReturn =
      limit !== undefined && Number.isFinite(limit)
        ? Math.max(0, Math.min(this.count, Math.floor(limit)))
        : this.count;

    const result: AuditEvent[] = [];
    for (let i = 0; i < maxToReturn; i++) {
      const idx = (this.head - 1 - i + this.maxEntries) % this.maxEntries;
      const entry = this.buffer[idx];
      if (entry !== undefined) {
        result.push(entry);
      }
    }
    return result;
  }

  public clear(): void {
    this.buffer = new Array<AuditEvent | undefined>(this.maxEntries);
    this.head = 0;
    this.count = 0;
    this.totalCount = 0;
    this.allowedCount = 0;
    this.warnedCount = 0;
    this.blockedCount = 0;
    this.totalDurationMs = 0;
  }

  public getStats(): AuditStats {
    const avgDurationMs =
      this.totalCount > 0
        ? Math.round((this.totalDurationMs / this.totalCount) * 1000) / 1000
        : 0;

    return {
      total: this.totalCount,
      allowed: this.allowedCount,
      warned: this.warnedCount,
      blocked: this.blockedCount,
      avgDurationMs,
      bufferSize: this.count,
      maxEntries: this.maxEntries,
    };
  }

  public subscribe(listener: AuditListener): () => void {
    this.listeners.add(listener);
    let active = true;
    return () => {
      if (active) {
        active = false;
        this.listeners.delete(listener);
      }
    };
  }

  public get subscriberCount(): number {
    return this.listeners.size;
  }
}
