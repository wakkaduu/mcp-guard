import { useMemo, useState } from 'react';
import type { FindingSeverity, SecurityFinding } from '../../lib/api';
import { severityBreakdown, SEVERITY_LABEL, sortBySeverity } from '../../presenters/findings';
import { GhostButton } from '../ui/Button';
import { FindingCard } from './FindingCard';

type Filter = FindingSeverity | 'ALL';

/** Findings, most severe first, all collapsed. Severity filter appears only when it helps. */
export function FindingList({ findings, emptyText }: { findings: readonly SecurityFinding[]; emptyText: string }) {
  const ordered = useMemo(() => sortBySeverity(findings), [findings]);
  const breakdown = useMemo(() => severityBreakdown(findings), [findings]);
  const [open, setOpen] = useState<ReadonlySet<number>>(() => new Set());
  const [filter, setFilter] = useState<Filter>('ALL');

  if (findings.length === 0) {
    return <p className="rounded-sm border border-line bg-pane px-4 py-3 text-[13px] text-muted">{emptyText}</p>;
  }

  const visible = filter === 'ALL' ? ordered : ordered.filter((o) => o.finding.severity === filter);
  const allOpen = visible.every((o) => open.has(o.index));
  const setOne = (index: number, next: boolean) =>
    setOpen((prev) => {
      const s = new Set(prev);
      if (next) s.add(index);
      else s.delete(index);
      return s;
    });

  return (
    <section aria-labelledby="findings-heading" className="flex flex-col gap-2">
      <div className="flex min-h-7 flex-wrap items-center gap-1.5">
        <h3 id="findings-heading" className="mr-1 text-[13px] font-semibold">
          Findings <span className="font-mono font-normal text-muted tabular-nums">{findings.length}</span>
        </h3>
        {breakdown.length > 1 && (
          <div role="group" aria-label="Filter by severity" className="flex flex-wrap gap-1">
            {(['ALL', ...breakdown.map((b) => b.severity)] as Filter[]).map((s) => {
              const active = filter === s;
              const count = s === 'ALL' ? findings.length : (breakdown.find((b) => b.severity === s)?.count ?? 0);
              return (
                <button
                  key={s}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(s)}
                  className={`inline-flex h-6 items-center gap-1 rounded-xs border px-2 text-[12px] font-medium ${
                    active ? 'border-ink bg-ink text-pane' : 'border-line bg-pane hover:border-line-strong'
                  }`}
                >
                  {s === 'ALL' ? 'All' : SEVERITY_LABEL[s]}
                  <span className={`font-mono text-[11px] tabular-nums ${active ? 'text-pane/70' : 'text-muted'}`}>{count}</span>
                </button>
              );
            })}
          </div>
        )}
        <GhostButton className="ml-auto" onClick={() => setOpen(allOpen ? new Set() : new Set(visible.map((o) => o.index)))}>
          {allOpen ? 'Collapse all' : 'Expand all'}
        </GhostButton>
      </div>

      <ol className="flex flex-col gap-1.5">
        {visible.map(({ finding, index }) => (
          <FindingCard key={index} finding={finding} open={open.has(index)} onOpenChange={(next) => setOne(index, next)} />
        ))}
      </ol>
    </section>
  );
}
