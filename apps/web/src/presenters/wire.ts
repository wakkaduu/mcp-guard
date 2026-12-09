import type { AuditEvent } from '../lib/api';
import { formatClock, formatMs } from '../lib/format';

export function wireCall(event: AuditEvent): string {
  return `${event.method}${event.toolName ? ` · ${event.toolName}` : ''}`;
}

/** Full one-line description, used for the row tooltip and accessible name. */
export function wireDescription(event: AuditEvent): string {
  const findings = `${event.findings.length} finding${event.findings.length === 1 ? '' : 's'}`;
  return `${event.verdict} · ${event.serverId} · ${wireCall(event)} · ${event.transport} · ${findings} · ${formatMs(event.durationMs)} ms · ${formatClock(event.timestamp)}`;
}
