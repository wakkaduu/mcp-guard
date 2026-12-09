import type { AuditStreamController } from '../../domain/AuditStreamController';
import { HealthMonitor } from '../../domain/HealthMonitor';
import { useStore } from '../../hooks/useStore';
import { formatUptime } from '../../lib/format';
import { streamLabel } from '../../presenters/system';

/** Secondary telemetry, revealed from the header status button. */
export function SystemPanel({ health: monitor, audit }: { health: HealthMonitor; audit: AuditStreamController }) {
  const { status, health, checkedAt, error } = useStore(monitor);
  const { stats, connection } = useStore(audit);
  const cache = health?.semanticProviders.cache;

  const rows: [string, string][] = [
    ['API', status === 'online' ? 'Online' : status === 'checking' ? 'Checking…' : `Offline${error ? ` · ${error}` : ''}`],
    ['Audit stream', streamLabel(connection)],
    ['Layer 2', HealthMonitor.layer2Label(health)],
    ['L2 cache', cache ? `${cache.size}/${cache.maxEntries} · ${cache.hits} hits` : '—'],
    ['Memory (RSS)', health ? `${health.memoryRssMb.toFixed(1)} MB` : '—'],
    ['Uptime', health ? formatUptime(health.uptimeSec) : '—'],
    ['Avg latency', `${stats.avgDurationMs.toFixed(1)} ms`],
    ['Verdicts', `${stats.blocked} block · ${stats.warned} warn · ${stats.allowed} allow`],
    ['Audit buffer', `${stats.bufferSize}/${stats.maxEntries}`],
    ['Version', health ? `v${health.version}` : '—'],
  ];

  return (
    <div>
      <dl aria-label="System telemetry" className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        {rows.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-rail-muted">{k}</dt>
            <dd className="font-mono text-[12px] break-words">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-3 flex items-center justify-between border-t border-rail-line pt-2 text-[11.5px] text-rail-muted">
        <span>{checkedAt ? `Checked ${new Date(checkedAt).toLocaleTimeString()}` : 'Not checked yet'}</span>
        <button
          type="button"
          onClick={() => void monitor.refresh()}
          className="inline-flex h-6 items-center rounded-xs px-2 font-medium text-rail-text hover:bg-rail-line"
        >
          Re-check
        </button>
      </div>
    </div>
  );
}
