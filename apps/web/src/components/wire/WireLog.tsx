import { useMemo, useState } from 'react';
import type { AuditStreamController } from '../../domain/AuditStreamController';
import type { InspectionSession } from '../../domain/InspectionSession';
import { useStore } from '../../hooks/useStore';
import type { Verdict } from '../../lib/api';
import { PaneHeader } from '../ui/PaneHeader';
import { Segmented } from '../ui/Segmented';
import { ClearButton, ClearFeedback } from './ClearControl';
import { useFreshIds } from './useFreshIds';
import { WireRow } from './WireRow';

type Filter = 'ALL' | Verdict;

export function WireLog({ audit, session, className = '' }: { audit: AuditStreamController; session: InspectionSession; className?: string }) {
  const { events, stats, connection } = useStore(audit);
  const { selectedWireEventId } = useStore(session);
  const [filter, setFilter] = useState<Filter>('ALL');
  const ids = useMemo(() => events.map((e) => e.id), [events]);
  const isFresh = useFreshIds(ids);
  const visible = filter === 'ALL' ? events : events.filter((e) => e.verdict === filter);

  return (
    <section aria-labelledby="wire-heading" className={`flex min-h-0 flex-col bg-canvas ${className}`}>
      <PaneHeader
        id="wire-heading"
        title="Wire Log"
        meta={
          connection === 'reconnecting' ? (
            <span className="text-warn">Reconnecting</span>
          ) : (
            <span className="font-mono tabular-nums">{stats.total}</span>
          )
        }
        actions={<ClearButton audit={audit} disabled={events.length === 0} />}
      />
      <ClearFeedback audit={audit} />

      {events.length > 0 && (
        <div className="border-b border-line bg-pane px-3 py-1.5">
          <Segmented<Filter>
            label="Filter by verdict"
            size="sm"
            value={filter}
            onChange={setFilter}
            options={[
              { value: 'ALL', label: 'All' },
              { value: 'BLOCK', label: 'Block', title: `${stats.blocked} blocked` },
              { value: 'WARN', label: 'Warn', title: `${stats.warned} warned` },
              { value: 'ALLOW', label: 'Allow', title: `${stats.allowed} allowed` },
            ]}
          />
        </div>
      )}

      {visible.length === 0 ? (
        <p className="px-3 py-4 text-[12.5px] text-muted">
          {events.length === 0 ? 'No traffic yet.' : 'No events match this filter.'}
        </p>
      ) : (
        <ol className="min-h-0 flex-1 overflow-y-auto" aria-label="Recorded events, newest first">
          {visible.map((e) => (
            <WireRow
              key={e.id}
              event={e}
              selected={e.id === selectedWireEventId}
              fresh={isFresh(e.id)}
              onSelect={() => session.selectWireEvent(e)}
            />
          ))}
        </ol>
      )}
    </section>
  );
}
