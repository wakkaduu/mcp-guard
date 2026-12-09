import type { AuditEvent } from '../../lib/api';
import { formatClock } from '../../lib/format';
import { wireCall, wireDescription } from '../../presenters/wire';
import { VerdictPill } from '../ui/Badge';

/** One recorded event: verdict, server, time. Call, findings and latency on hover. */
export function WireRow({ event, selected, fresh, onSelect }: { event: AuditEvent; selected: boolean; fresh: boolean; onSelect: () => void }) {
  return (
    <li className={fresh ? 'animate-row-in' : undefined}>
      <button
        type="button"
        aria-current={selected ? 'true' : undefined}
        aria-label={wireDescription(event)}
        title={wireDescription(event)}
        onClick={onSelect}
        className={`flex h-9 w-full items-center gap-2.5 border-b border-l-[3px] border-b-line pr-3 pl-[9px] text-left ${
          selected ? 'border-l-ink bg-pane' : 'border-l-transparent hover:bg-pane/70'
        }`}
      >
        <VerdictPill verdict={event.verdict} size="xs" />
        <span className="min-w-0 flex-1 truncate font-mono text-[12px]">
          {event.serverId}
          <span className="sr-only"> · {wireCall(event)}</span>
        </span>
        <time dateTime={event.timestamp} className="font-mono text-[11px] text-muted tabular-nums">
          {formatClock(event.timestamp)}
        </time>
      </button>
    </li>
  );
}
