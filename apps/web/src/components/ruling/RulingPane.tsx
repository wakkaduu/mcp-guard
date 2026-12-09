import type { InspectionSession } from '../../domain/InspectionSession';
import type { WorkbenchLayout } from '../../domain/WorkbenchLayout';
import { useStore } from '../../hooks/useStore';
import { sourceLabel } from '../../presenters/ruling';
import { IconButton } from '../ui/Button';
import { PanelIcon } from '../ui/Icon';
import { PaneHeader } from '../ui/PaneHeader';
import { ProgressLine } from '../ui/ProgressLine';
import { FindingList } from './FindingList';
import { LockfileDiff } from './LockfileDiff';
import { RunErrorNotice } from './RunErrorNotice';
import { StaleNotice } from './StaleNotice';
import { VerdictCard } from './VerdictCard';

/** Composes the Ruling object view. */
export function RulingPane({ session, layout, className = '' }: { session: InspectionSession; layout: WorkbenchLayout; className?: string }) {
  const { ruling, run } = useStore(session);
  const running = run.status === 'running';

  return (
    <section id="ruling-pane" aria-labelledby="ruling-heading" aria-busy={running} className={`flex min-h-0 min-w-0 flex-col bg-canvas ${className}`}>
      <PaneHeader
        id="ruling-heading"
        title="Ruling"
        meta={running ? 'Inspecting…' : ruling ? sourceLabel(ruling) : undefined}
        actions={
          <span className="hidden lg:contents">
            <IconButton label="Collapse ruling panel" onClick={() => layout.togglePane('right')}>
              <PanelIcon side="right" collapsed={false} />
            </IconButton>
          </span>
        }
      />
      <ProgressLine active={running} label="Inspection in progress" />

      {!ruling ? (
        <div className="flex flex-col gap-3 p-4">
          <RunErrorNotice session={session} hasRuling={false} />
          <p className="rounded-sm border border-dashed border-line-strong px-4 py-6 text-[13px] text-muted">
            {running ? 'Inspecting the specimen…' : 'Press Inspect, or pick a Wire Log event.'}
          </p>
        </div>
      ) : (
        <div className={`flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4 transition-opacity ${running ? 'opacity-60' : ''}`}>
          <RunErrorNotice session={session} hasRuling />
          {run.status !== 'error' && <StaleNotice session={session} />}
          <div aria-live="polite">
            <VerdictCard ruling={ruling} />
          </div>
          {ruling.lockfileDiff && <LockfileDiff key={`lock-${ruling.id}`} diff={ruling.lockfileDiff} />}
          <FindingList
            key={ruling.id}
            findings={ruling.findings}
            emptyText={ruling.wire ? 'No findings recorded for this event.' : 'No findings. The payload passed every check.'}
          />
        </div>
      )}
    </section>
  );
}
