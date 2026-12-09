import type { Specimen } from '../../domain/InspectionSession';
import { pad2 } from '../../lib/format';
import { VerdictPill } from '../ui/Badge';
import { InfoTip } from '../ui/Popover';

/** Title and expected verdict; description and category on demand. */
export function SpecimenHeader({ specimen }: { specimen: Specimen }) {
  return (
    <header className="flex items-start gap-3 border-b border-line px-5 py-3.5">
      <span className="mt-[3px] font-mono text-[12px] text-muted tabular-nums">{pad2(specimen.index)}</span>
      <h2 id="specimen-title" className="min-w-0 flex-1 text-[16px] leading-snug font-semibold">
        {specimen.title}
      </h2>
      <div className="flex shrink-0 items-center gap-1">
        <span className="sr-only">Expected verdict</span>
        <VerdictPill verdict={specimen.expectedVerdict} />
        <InfoTip label="About this specimen" align="end" width={340}>
          <p className="text-[11px] font-semibold tracking-[0.06em] text-muted uppercase">{specimen.category}</p>
          <p className="mt-1">{specimen.summary}</p>
          <p className="mt-2 text-muted">
            Expected verdict: <span className="font-semibold text-ink">{specimen.expectedVerdict}</span>
          </p>
        </InfoTip>
      </div>
    </header>
  );
}
