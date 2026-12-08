import type { ReactNode } from 'react';
import type { AuditStreamController } from '../domain/AuditStreamController';
import { HealthMonitor } from '../domain/HealthMonitor';
import { useStore } from '../hooks/useStore';
import { formatUptime } from '../lib/format';

function Metric({
  label,
  children,
  title,
  chip = false,
}: {
  label: string;
  children: ReactNode;
  title?: string;
  chip?: boolean;
}) {
  return (
    <div
      className={`flex items-baseline gap-1.5 whitespace-nowrap ${
        chip ? 'rounded-xs border border-rail-line bg-rail-chip px-2 py-[3px]' : ''
      }`}
      title={title}
    >
      <dt className="text-rail-muted">{label}</dt>
      <dd className="font-medium tabular-nums text-rail-text">{children}</dd>
    </div>
  );
}

function Divider() {
  return <span aria-hidden="true" className="hidden h-4 w-px bg-rail-line lg:block" />;
}

/** Geometric shield formed by two brackets around a gate. */
function GuardMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="shrink-0">
      <path d="M8 1.25 2.5 3.25v4.1c0 3.35 2.3 5.95 5.5 7.4 3.2-1.45 5.5-4.05 5.5-7.4v-4.1L8 1.25Z" stroke="#F4F5F7" strokeWidth="1.4" strokeLinejoin="round" />
      <path d="M6.4 5.4H5.4v4.4h1M9.6 5.4h1v4.4h-1" stroke="#F4F5F7" strokeWidth="1.3" strokeLinecap="square" />
      <path d="M8 5.6v4" stroke="#34D399" strokeWidth="1.4" strokeLinecap="square" />
    </svg>
  );
}

export function TopRail({
  health: healthMonitor,
  audit: auditStream,
  cliOpen,
  onToggleCli,
}: {
  health: HealthMonitor;
  audit: AuditStreamController;
  cliOpen: boolean;
  onToggleCli: () => void;
}) {
  const { status, health } = useStore(healthMonitor);
  const { stats, connection } = useStore(auditStream);
  const l2 = HealthMonitor.layer2Label(health);
  const cache = health?.semanticProviders.cache;
  const live = connection === 'connected';

  return (
    <header className="flex min-h-10 shrink-0 flex-wrap items-stretch bg-rail text-rail-text lg:h-10 lg:flex-nowrap">
      <div className="flex h-10 flex-1 items-center gap-2 px-4 lg:flex-none lg:border-r lg:border-rail-line">
        <GuardMark />
        <h1 className="font-mono text-[13px] font-semibold tracking-[0.14em]">MCP-GUARD</h1>
        <span className="font-mono text-[11px] text-rail-muted">v{health?.version ?? '0.1.0'}</span>
      </div>

      <dl
        aria-label="System telemetry"
        className="order-last flex w-full min-w-0 flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-rail-line px-4 py-2 font-mono text-[11px] lg:order-none lg:w-auto lg:flex-1 lg:flex-nowrap lg:overflow-hidden lg:border-t-0 lg:py-0"
      >
        <div className="flex items-baseline gap-1.5 whitespace-nowrap" aria-live="polite">
          <dt className="text-rail-muted">API</dt>
          <dd>
            <button
              type="button"
              onClick={() => void healthMonitor.refresh()}
              title="Re-check /health"
              className={`rounded-xs font-medium hover:underline focus-visible:outline-rail-text ${
                status === 'offline' ? 'text-[#F87171]' : status === 'checking' ? 'text-rail-muted' : 'text-rail-text'
              }`}
            >
              {status === 'online' ? 'ONLINE' : status === 'checking' ? 'CHECKING' : 'OFFLINE'}
            </button>
          </dd>
        </div>
        {health && <Metric label="UP">{formatUptime(health.uptimeSec)}</Metric>}
        <Metric chip label="RSS" title="Resident set size of the proxy process">
          {health ? `${health.memoryRssMb.toFixed(1)} MB` : '—'}
        </Metric>
        <Metric
          chip
          label="L2"
          title={
            cache
              ? `Layer 2 cache ${cache.size}/${cache.maxEntries} entries, ${cache.hits} hits`
              : 'Layer 2 semantic provider status'
          }
        >
          {l2}
        </Metric>
        <Divider />
        <div className="flex items-baseline gap-1.5 whitespace-nowrap">
          <dt className="sr-only">Audit stream</dt>
          <dd className={`flex items-center gap-1.5 font-medium ${live ? 'text-rail-text' : 'text-rail-muted'}`}>
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 rounded-full ${
                live ? 'live-dot bg-live' : connection === 'reconnecting' ? 'bg-[#FBBF24]' : 'bg-rail-muted'
              }`}
            />
            {live ? 'SSE LIVE' : connection === 'reconnecting' ? 'SSE RECONNECTING' : 'SSE CONNECTING'}
          </dd>
        </div>
        <Metric label="TOTAL">{stats.total}</Metric>
        <Metric chip label="BLOCKED">
          <span className={stats.blocked > 0 ? 'text-[#F87171]' : undefined}>{stats.blocked}</span>
        </Metric>
        <Metric label="AVG MS">{stats.avgDurationMs.toFixed(1)}</Metric>
      </dl>

      <button
        type="button"
        onClick={onToggleCli}
        aria-expanded={cliOpen}
        aria-controls="cli-drawer"
        className={`flex h-10 items-center border-l border-rail-line px-4 font-mono text-[11px] font-medium tracking-[0.1em] uppercase focus-visible:outline-rail-text ${
          cliOpen ? 'bg-rail-text text-rail' : 'text-rail-text hover:bg-rail-chip'
        }`}
      >
        CLI &amp; Proxy
      </button>
    </header>
  );
}
