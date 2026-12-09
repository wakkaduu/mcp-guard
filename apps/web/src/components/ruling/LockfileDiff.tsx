import type { LockfileDiff as Diff } from '../../lib/api';
import { shortHash } from '../../lib/format';
import { Disclosure } from '../ui/Disclosure';

type RowStatus = 'unchanged' | 'mutated' | 'unpinned' | 'removed' | 'duplicate';

interface Row {
  tool: string;
  status: RowStatus;
  fields: string;
  expected?: string;
  actual?: string;
}

const STATUS: Record<RowStatus, { label: string; className: string }> = {
  mutated: { label: 'Mutated', className: 'text-block font-semibold' },
  duplicate: { label: 'Duplicate', className: 'text-block font-semibold' },
  unpinned: { label: 'Not pinned', className: 'text-warn font-medium' },
  removed: { label: 'Removed', className: 'text-muted' },
  unchanged: { label: 'Unchanged', className: 'text-allow' },
};

function rowsFor(diff: Diff): Row[] {
  return [
    ...diff.mutatedTools.map<Row>((m) => ({
      tool: m.toolName,
      status: 'mutated',
      fields: m.changedFields.join(', '),
      expected: m.expectedSha256,
      actual: m.actualSha256,
    })),
    ...(diff.duplicateTools ?? []).map<Row>((t) => ({ tool: t, status: 'duplicate', fields: '—' })),
    ...diff.addedTools.map<Row>((t) => ({ tool: t, status: 'unpinned', fields: '—' })),
    ...diff.removedTools.map<Row>((t) => ({ tool: t, status: 'removed', fields: '—' })),
    ...diff.unchangedTools.map<Row>((t) => ({ tool: t, status: 'unchanged', fields: '—' })),
  ];
}

function Hash({ expected, actual, changed }: { expected?: string; actual?: string; changed: boolean }) {
  return (
    <span title={`pinned ${expected ?? '—'}\nlive   ${actual ?? '—'}`}>
      {shortHash(expected, 8)} <span aria-hidden="true">→</span>
      <span className="sr-only">now</span> <span className={changed ? 'text-block' : undefined}>{shortHash(actual, 8)}</span>
    </span>
  );
}

/** Summary line by default; per-tool SHA-256 table on demand. */
export function LockfileDiff({ diff }: { diff: Diff }) {
  const rows = rowsFor(diff);
  const changed = rows.filter((r) => r.status !== 'unchanged').length;
  const state = !diff.serverFound ? 'Server not pinned' : diff.manifestMatch ? 'Manifest matches' : 'Manifest drift';
  const tone = diff.manifestMatch && diff.serverFound ? 'text-allow' : 'text-block';

  return (
    <section aria-label="Lockfile Diff" className="rounded-sm border border-line bg-pane">
      <Disclosure
        summaryClassName="min-h-10 px-3.5 py-2 hover:bg-sunken"
        summary={
          <span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2">
            <span className="text-[13px] font-semibold">Lockfile</span>
            <span className={`text-[12.5px] font-semibold ${tone}`}>{state}</span>
            <span className="text-[12px] text-muted">
              {changed} of {rows.length} tools changed
            </span>
          </span>
        }
        bodyClassName="border-t border-line"
      >
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[12.5px]">
            <caption className="sr-only">Pinned versus live tool digests for {diff.serverId}</caption>
            <thead>
              <tr className="border-b border-line bg-sunken text-[12px] text-muted">
                <th scope="col" className="px-3.5 py-1.5 font-medium">Tool</th>
                <th scope="col" className="px-2 py-1.5 font-medium">Status</th>
                <th scope="col" className="px-2 py-1.5 font-medium">Changed</th>
                <th scope="col" className="py-1.5 pr-3.5 pl-2 font-medium whitespace-nowrap">SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={`${r.status}-${r.tool}-${i}`} className="border-b border-line last:border-b-0">
                  <th scope="row" className="px-3.5 py-1.5 font-mono text-[12px] font-medium whitespace-nowrap">{r.tool}</th>
                  <td className={`px-2 py-1.5 whitespace-nowrap ${STATUS[r.status].className}`}>{STATUS[r.status].label}</td>
                  <td className="px-2 py-1.5 font-mono text-[12px]">{r.fields}</td>
                  <td className="py-1.5 pr-3.5 pl-2 font-mono text-[11.5px] whitespace-nowrap text-muted">
                    {r.expected ? <Hash expected={r.expected} actual={r.actual} changed /> : '—'}
                  </td>
                </tr>
              ))}
              <tr className="border-t border-line bg-sunken">
                <th scope="row" className="px-3.5 py-1.5 text-[12px] font-medium text-muted">Manifest · {diff.serverId}</th>
                <td className={`px-2 py-1.5 ${diff.manifestMatch ? 'text-allow' : 'font-semibold text-block'}`}>
                  {diff.manifestMatch ? 'Match' : 'Drift'}
                </td>
                <td className="px-2 py-1.5 text-muted">—</td>
                <td className="py-1.5 pr-3.5 pl-2 font-mono text-[11.5px] whitespace-nowrap text-muted">
                  <Hash expected={diff.expectedManifestSha256} actual={diff.actualManifestSha256} changed={!diff.manifestMatch} />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </Disclosure>
    </section>
  );
}
