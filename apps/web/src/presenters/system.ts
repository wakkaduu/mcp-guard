import type { WireConnection } from '../domain/AuditStreamController';
import type { HealthStatus } from '../domain/HealthMonitor';

export type SystemTone = 'ok' | 'degraded' | 'down' | 'pending';

/** Collapses API health and audit-stream state into one status for the header. */
export function systemStatus(api: HealthStatus, stream: WireConnection): { tone: SystemTone; label: string } {
  if (api === 'offline') return { tone: 'down', label: 'Offline' };
  if (api === 'checking') return { tone: 'pending', label: 'Connecting' };
  if (stream === 'connected') return { tone: 'ok', label: 'Live' };
  if (stream === 'reconnecting') return { tone: 'degraded', label: 'Reconnecting' };
  return { tone: 'pending', label: 'Connecting' };
}

export function streamLabel(stream: WireConnection): string {
  return stream === 'connected' ? 'Live' : stream === 'reconnecting' ? 'Reconnecting (polling)' : 'Connecting';
}
