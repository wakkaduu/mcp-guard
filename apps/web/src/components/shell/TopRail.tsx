import type { AuditStreamController } from '../../domain/AuditStreamController';
import type { HealthMonitor } from '../../domain/HealthMonitor';
import { useStore } from '../../hooks/useStore';
import { systemStatus, type SystemTone } from '../../presenters/system';
import { Popover } from '../ui/Popover';
import { SystemPanel } from './SystemPanel';

const DOT: Record<SystemTone, string> = {
  ok: 'live-dot bg-live',
  degraded: 'bg-rail-warn',
  down: 'bg-rail-danger',
  pending: 'bg-rail-muted',
};

/** Bracket shield: two brackets around a gate. */
function GuardMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" className="shrink-0">
      <path
        d="M8 1.25 2.5 3.25v4.1c0 3.35 2.3 5.95 5.5 7.4 3.2-1.45 5.5-4.05 5.5-7.4v-4.1L8 1.25Z"
        stroke="var(--color-rail-text)"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <path d="M6.4 5.4H5.4v4.4h1M9.6 5.4h1v4.4h-1" stroke="var(--color-rail-text)" strokeWidth="1.3" strokeLinecap="square" />
      <path d="M8 5.6v4" stroke="var(--color-live)" strokeWidth="1.4" strokeLinecap="square" />
    </svg>
  );
}

/**
 * Header: identity, one combined system status (details on demand), the two
 * numbers that matter (blocked / inspected), and the CLI drawer.
 */
export function TopRail({
  health,
  audit,
  cliOpen,
  onToggleCli,
}: {
  health: HealthMonitor;
  audit: AuditStreamController;
  cliOpen: boolean;
  onToggleCli: () => void;
}) {
  const { status: api } = useStore(health);
  const { stats, connection } = useStore(audit);
  const status = systemStatus(api, connection);

  return (
    <header className="on-dark flex h-11 shrink-0 items-center gap-1 bg-rail pr-1 pl-4 text-rail-text">
      <div className="flex items-center gap-2 pr-3">
        <GuardMark />
        <h1 className="text-[13px] font-semibold tracking-[0.12em]">MCP-GUARD</h1>
      </div>

      <Popover
        label="System status"
        tone="dark"
        width={300}
        trigger={(p) => (
          <button
            type="button"
            {...p}
            aria-label={`System status: ${status.label}. Show details`}
            className="inline-flex h-8 items-center gap-2 rounded-xs px-2 text-[12px] font-medium hover:bg-rail-chip"
          >
            <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${DOT[status.tone]}`} />
            <span>{status.label}</span>
          </button>
        )}
      >
        <SystemPanel health={health} audit={audit} />
      </Popover>

      <p className="ml-2 hidden items-baseline gap-3 text-[12px] text-rail-muted sm:flex">
        <span>
          <span className={`font-mono font-semibold tabular-nums ${stats.blocked > 0 ? 'text-rail-danger' : 'text-rail-text'}`}>
            {stats.blocked}
          </span>{' '}
          blocked
        </span>
        <span>
          <span className="font-mono font-semibold text-rail-text tabular-nums">{stats.total}</span> inspected
        </span>
      </p>

      <button
        type="button"
        onClick={onToggleCli}
        aria-expanded={cliOpen}
        aria-controls="cli-drawer"
        className={`ml-auto inline-flex h-8 items-center rounded-xs px-3 text-[12px] font-semibold ${
          cliOpen ? 'bg-rail-text text-rail' : 'text-rail-text hover:bg-rail-chip'
        }`}
      >
        CLI &amp; Proxy
      </button>
    </header>
  );
}
