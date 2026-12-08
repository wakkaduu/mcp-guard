import type { SecurityFinding } from '../lib/api';
import { SEVERITY_RANK, SEVERITY_TAG } from './tokens';

/**
 * All finding content (messages, evidence, decoded Unicode, LLM rationale) is
 * attacker-influenced and rendered strictly as React text nodes.
 */
function FindingRow({ finding }: { finding: SecurityFinding }) {
  const rationale = typeof finding.evidence?.['rationale'] === 'string' ? finding.evidence['rationale'] : null;
  const evidenceKeys = finding.evidence ? Object.keys(finding.evidence) : [];
  const codePoints = finding.codePoints ?? [];
  const hasRevealed = finding.revealedText !== undefined && finding.revealedText.length > 0;

  return (
    <li className="rounded-sm border border-line bg-pane px-4 py-3.5">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px]">
        <span className={`rounded-xs border px-1.5 py-px text-[10px] font-semibold tracking-wider ${SEVERITY_TAG[finding.severity]}`}>
          {finding.severity}
        </span>
        <span className="font-semibold text-ink">{finding.code}</span>
        <span className="text-muted">{finding.layer === 'layer2_semantic' ? 'L2 semantic' : 'L1 deterministic'}</span>
      </div>

      <h4 className="mt-1.5 text-[13px] leading-snug font-semibold">{finding.title}</h4>

      {(finding.toolName || finding.fieldPath) && (
        <div className="mt-1.5 flex flex-wrap gap-1.5 font-mono text-[10.5px]">
          {finding.toolName && (
            <span className="rounded-xs border border-line bg-canvas px-1.5 py-px break-all">
              <span className="text-muted">tool </span>
              {finding.toolName}
            </span>
          )}
          {finding.fieldPath && (
            <span className="rounded-xs border border-line bg-canvas px-1.5 py-px break-all">
              <span className="text-muted">path </span>
              {finding.fieldPath}
            </span>
          )}
        </div>
      )}

      <p className="mt-1.5 max-w-[78ch] text-[12.5px] leading-relaxed break-words">{finding.message}</p>

      {hasRevealed && (
        <div className="mt-3 rounded-xs border border-[#f5b4b4] border-l-4 border-l-block bg-block-tint px-3 py-2.5">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <span className="font-mono text-[10.5px] font-semibold tracking-[0.1em] text-block uppercase">Decoded hidden text</span>
            {codePoints.length > 0 && (
              <span className="font-mono text-[10.5px] text-muted">
                {codePoints.slice(0, 4).join(' ')}
                {codePoints.length > 4 ? ` +${codePoints.length - 4}` : ''}
              </span>
            )}
          </div>
          <pre className="mt-1.5 rounded-xs border border-[#f5b4b4] bg-pane px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap text-ink">{finding.revealedText}</pre>
        </div>
      )}

      {!hasRevealed && codePoints.length > 0 && (
        <p className="mt-2 font-mono text-[11px] break-all text-warn">
          {codePoints.slice(0, 12).join(' ')}
          {codePoints.length > 12 ? ` +${codePoints.length - 12}` : ''}
        </p>
      )}

      {rationale && (
        <div className="mt-3 rounded-xs border border-line border-l-4 border-l-warn bg-warn-tint px-3 py-2">
          <span className="label-caps">L2 rationale</span>
          <p className="mt-0.5 text-[12px] leading-relaxed break-words">{rationale}</p>
        </div>
      )}

      {evidenceKeys.length > 0 && (
        <details className="mt-2">
          <summary className="cursor-pointer font-mono text-[11px] text-muted select-none hover:text-ink">
            Evidence, redacted · {evidenceKeys.length} {evidenceKeys.length === 1 ? 'field' : 'fields'}
          </summary>
          <pre className="code-well mt-1.5 overflow-x-auto rounded-xs bg-code p-3 font-mono text-[11px] leading-relaxed text-code-text">
            {JSON.stringify(finding.evidence, null, 2)}
          </pre>
        </details>
      )}
    </li>
  );
}

export function FindingList({ findings, emptyText }: { findings: readonly SecurityFinding[]; emptyText: string }) {
  if (findings.length === 0) {
    return (
      <p className="rounded-sm border border-line bg-pane px-4 py-4 text-[12.5px] leading-relaxed text-muted">{emptyText}</p>
    );
  }
  const ordered = findings
    .map((f, i) => ({ f, i }))
    .sort((a, b) => SEVERITY_RANK[a.f.severity] - SEVERITY_RANK[b.f.severity] || a.i - b.i);
  return (
    <ol className="flex flex-col gap-2">
      {ordered.map(({ f, i }) => (
        <FindingRow key={`${f.code}-${i}`} finding={f} />
      ))}
    </ol>
  );
}
