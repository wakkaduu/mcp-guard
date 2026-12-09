import type { SecurityFinding } from '../../lib/api';
import { REMEDIATION } from '../../lib/remediation';
import { evidenceFieldCount, LAYER_NAME, rationaleOf } from '../../presenters/findings';
import { SeverityBadge } from '../ui/Badge';
import { Disclosure } from '../ui/Disclosure';
import { SEVERITY_EDGE } from '../ui/tokens';

/*
 * All finding content (messages, evidence, decoded Unicode, LLM rationale) is
 * attacker-influenced and rendered strictly as React text nodes.
 */

const nested = {
  className: 'mt-2',
  summaryClassName: 'h-7 rounded-xs text-[12.5px] font-medium text-muted hover:text-ink',
} as const;

function Facts({ finding }: { finding: SecurityFinding }) {
  const rows: [string, string][] = [['Code', finding.code], ['Layer', LAYER_NAME[finding.layer]]];
  if (finding.toolName) rows.push(['Tool', finding.toolName]);
  if (finding.fieldPath) rows.push(['Path', finding.fieldPath]);
  if (finding.serverId) rows.push(['Server', finding.serverId]);
  return (
    <dl className="mt-2.5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-0.5 text-[12px]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="font-mono break-all">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function FindingBody({ finding }: { finding: SecurityFinding }) {
  const action = REMEDIATION[finding.code];
  const rationale = rationaleOf(finding);
  const evidenceCount = evidenceFieldCount(finding);
  const codePoints = finding.codePoints ?? [];
  const revealed = finding.revealedText && finding.revealedText.length > 0 ? finding.revealedText : null;

  return (
    <div className="border-t border-line px-3.5 py-3 sm:pl-[42px]">
      <p className="max-w-[78ch] text-[13px] leading-relaxed break-words">{finding.message}</p>

      {action && (
        <p className="mt-2.5 rounded-xs bg-sunken px-3 py-2 text-[12.5px] leading-relaxed">
          <span className="font-semibold">Recommended: </span>
          {action}
        </p>
      )}

      <Facts finding={finding} />

      {revealed && (
        <Disclosure {...nested} summary={<span className="font-semibold text-block">Decoded hidden text</span>}>
          <div className="mt-1 rounded-xs border border-block-line border-l-[3px] border-l-block bg-block-tint p-2.5">
            {codePoints.length > 0 && (
              <p className="mb-1.5 font-mono text-[11px] text-muted">
                {codePoints.slice(0, 6).join(' ')}
                {codePoints.length > 6 ? ` +${codePoints.length - 6} more` : ''}
              </p>
            )}
            <pre className="rounded-xs border border-block-line bg-pane px-2.5 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap">
              {revealed}
            </pre>
          </div>
        </Disclosure>
      )}

      {!revealed && codePoints.length > 0 && (
        <Disclosure {...nested} summary={<span>Code points · {codePoints.length}</span>}>
          <p className="mt-1 font-mono text-[11.5px] break-all text-warn">{codePoints.join(' ')}</p>
        </Disclosure>
      )}

      {rationale && (
        <Disclosure {...nested} summary={<span>Layer 2 rationale</span>}>
          <p className="mt-1 rounded-xs border border-line bg-sunken px-3 py-2 text-[12.5px] leading-relaxed break-words">{rationale}</p>
        </Disclosure>
      )}

      {evidenceCount > 0 && (
        <Disclosure {...nested} summary={<span>Evidence (redacted) · {evidenceCount}</span>}>
          <pre className="code-well mt-1 max-h-72 overflow-auto rounded-xs bg-code p-3 font-mono text-[11.5px] leading-relaxed text-code-text">
            {JSON.stringify(finding.evidence, null, 2)}
          </pre>
        </Disclosure>
      )}
    </div>
  );
}

/** Collapsed: severity and title only. Expanded: message, action, facts, then deeper disclosures. */
export function FindingCard({ finding, open, onOpenChange }: { finding: SecurityFinding; open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <li className={`rounded-sm border border-l-[3px] border-line bg-pane ${SEVERITY_EDGE[finding.severity]}`}>
      <Disclosure
        open={open}
        onOpenChange={onOpenChange}
        summaryClassName="min-h-10 gap-2.5 px-3.5 py-2 hover:bg-sunken"
        summary={
          <>
            <SeverityBadge severity={finding.severity} />
            <span className="min-w-0 flex-1 text-[13px] leading-snug font-medium">{finding.title}</span>
          </>
        }
      >
        <FindingBody finding={finding} />
      </Disclosure>
    </li>
  );
}
