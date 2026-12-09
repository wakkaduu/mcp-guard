import type { Ruling } from '../../domain/InspectionSession';
import { formatMs } from '../../lib/format';
import { outcome, riskOf, rulingDetails, threatSummary } from '../../presenters/ruling';
import { Disclosure } from '../ui/Disclosure';
import { VERDICT_EDGE, VERDICT_FILL, VERDICT_SOLID, VERDICT_TEXT } from '../ui/tokens';

function RiskMeter({ ruling }: { ruling: Ruling }) {
  const score = riskOf(ruling);
  const lit = Math.ceil(score / 10);
  return (
    <div role="meter" aria-label="Risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score} className="grid flex-1 grid-cols-10 gap-[3px]">
      {Array.from({ length: 10 }, (_, i) => (
        <span key={i} className={`h-1.5 rounded-[1px] ${i < lit ? VERDICT_FILL[ruling.verdict] : 'bg-track'}`} />
      ))}
    </div>
  );
}

/**
 * Essentials first: verdict, outcome, threat summary, risk, latency.
 * Everything else (server, source, layers, semantic header) under Details.
 */
export function VerdictCard({ ruling }: { ruling: Ruling }) {
  const score = riskOf(ruling);
  return (
    <article aria-label={`Verdict ${ruling.verdict}`} className={`rounded-sm border border-l-4 border-line bg-pane ${VERDICT_EDGE[ruling.verdict]}`}>
      <div className="flex items-start gap-3.5 px-4 pt-4">
        <span className={`rounded-xs px-3 py-1.5 text-[20px] leading-none font-bold tracking-[0.08em] ${VERDICT_SOLID[ruling.verdict]}`}>
          {ruling.verdict}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[14px] leading-snug font-semibold">{outcome(ruling)}</p>
          <p className="mt-0.5 text-[12.5px] text-muted">{threatSummary(ruling)}</p>
        </div>
      </div>

      <div className="flex items-center gap-4 px-4 pt-4 pb-3.5">
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <span className="text-[12px] text-muted">Risk</span>
          <RiskMeter ruling={ruling} />
          <span className={`w-[52px] text-right font-mono text-[13px] font-semibold tabular-nums ${VERDICT_TEXT[ruling.verdict]}`}>
            {score}/100
          </span>
        </div>
        <span className="shrink-0 text-[12px] text-muted">
          <span className="font-mono text-[13px] font-semibold text-ink tabular-nums">{formatMs(ruling.durationMs)}</span> ms
        </span>
      </div>

      <Disclosure
        className="border-t border-line"
        summary={<span className="text-[12px] font-medium">Details</span>}
        summaryClassName="h-8 px-4 text-muted hover:bg-sunken hover:text-ink"
        bodyClassName="px-4 pb-3"
      >
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-[12.5px]">
          {rulingDetails(ruling).map((row) => (
            <div key={row.label} className="contents">
              <dt className="text-muted">{row.label}</dt>
              <dd className={`break-words ${row.mono ? 'font-mono text-[12px]' : ''}`}>{row.value}</dd>
            </div>
          ))}
        </dl>
      </Disclosure>
    </article>
  );
}
