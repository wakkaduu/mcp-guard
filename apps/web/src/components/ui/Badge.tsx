import type { FindingSeverity, Verdict } from '../../lib/api';
import { SEVERITY_LABEL } from '../../presenters/findings';
import { SEVERITY_BADGE, VERDICT_PILL } from './tokens';

export function VerdictPill({ verdict, size = 'sm' }: { verdict: Verdict; size?: 'xs' | 'sm' }) {
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center rounded-xs font-semibold tracking-[0.04em] ${VERDICT_PILL[verdict]} ${
        size === 'xs' ? 'h-[18px] min-w-[44px] px-1.5 text-[10px]' : 'h-5 min-w-[50px] px-2 text-[11px]'
      }`}
    >
      {verdict}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  return (
    <span
      className={`inline-flex h-[18px] w-[62px] shrink-0 items-center justify-center rounded-xs text-[10.5px] font-semibold tracking-[0.02em] ${SEVERITY_BADGE[severity]}`}
    >
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
