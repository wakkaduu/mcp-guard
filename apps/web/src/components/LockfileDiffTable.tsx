import type { LockfileDiff } from '../lib/api';
import { shortHash } from '../lib/format';
import { SectionHeader } from './SectionHeader';

type RowStatus = 'unchanged' | 'mutated' | 'unpinned' | 'removed' | 'duplicate';

interface Row {
  tool: string;
  status: RowStatus;
  fields: string;
  expected?: string;
  actual?: string;
}

const STATUS_CLASS: Record<RowStatus, string> = {
  unchanged: 'text-allow',
  mutated: 'text-block font-semibold',
  duplicate: 'text-block font-semibold',
  unpinned: 'text-warn',
  removed: 'text-muted',
};

function rowsFor(diff: LockfileDiff): Row[] {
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

export function LockfileDiffTable({ diff }: { diff: LockfileDiff }) {
  const rows = rowsFor(diff);
  return (
    <section aria-labelledby="lockfile-heading" className="overflow-hidden rounded-sm border border-line bg-pane">
      <SectionHeader id="lockfile-heading" title="Lockfile Diff" meta={diff.serverId}>
        <span
          className={`font-mono text-[10.5px] font-semibold tracking-wider ${
            diff.manifestMatch ? 'text-allow' : 'text-block'
          }`}
        >
          {!diff.serverFound ? 'SERVER NOT PINNED' : diff.manifestMatch ? 'MANIFEST MATCH' : 'MANIFEST DRIFT'}
        </span>
      </SectionHeader>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left font-mono text-[11.5px] tabular-nums">
          <thead>
            <tr className="label-caps border-b border-line bg-canvas">
              <th scope="col" className="px-4 py-1.5 font-medium">Tool</th>
              <th scope="col" className="px-2 py-1.5 font-medium">Status</th>
              <th scope="col" className="px-2 py-1.5 font-medium">Δ Fields</th>
              <th scope="col" className="py-1.5 pr-4 pl-2 font-medium whitespace-nowrap">SHA-256 pinned → live</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={`${r.status}-${r.tool}-${i}`} className={`border-b border-line ${r.status === 'mutated' ? 'bg-block-tint' : ''}`}>
                <th scope="row" className="px-4 py-1.5 font-medium whitespace-nowrap">{r.tool}</th>
                <td className={`px-2 py-1.5 ${STATUS_CLASS[r.status]}`}>{r.status}</td>
                <td className="px-2 py-1.5">{r.fields}</td>
                <td className="py-1.5 pr-4 pl-2 whitespace-nowrap text-muted">
                  {r.expected ? (
                    <span title={`pinned ${r.expected}\nlive   ${r.actual ?? ''}`}>
                      {shortHash(r.expected, 8)} → <span className="text-block">{shortHash(r.actual, 8)}</span>
                    </span>
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
            ))}
            <tr>
              <th scope="row" className="px-4 py-1.5 font-medium text-muted">manifest</th>
              <td className={`px-2 py-1.5 ${diff.manifestMatch ? 'text-allow' : 'text-block font-semibold'}`}>
                {diff.manifestMatch ? 'match' : 'drift'}
              </td>
              <td className="px-2 py-1.5">—</td>
              <td className="py-1.5 pr-4 pl-2 whitespace-nowrap text-muted">
                <span title={`pinned ${diff.expectedManifestSha256 ?? '—'}\nlive   ${diff.actualManifestSha256}`}>
                  {shortHash(diff.expectedManifestSha256, 8)} →{' '}
                  <span className={diff.manifestMatch ? undefined : 'text-block'}>{shortHash(diff.actualManifestSha256, 8)}</span>
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  );
}
