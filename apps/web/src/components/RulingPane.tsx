import type { InspectionSession, Ruling } from '../domain/InspectionSession';
import { useStore } from '../hooks/useStore';
import { formatClock, formatMs } from '../lib/format';
import { FindingList } from './FindingList';
import { LockfileDiffTable } from './LockfileDiffTable';
import { SectionHeader } from './SectionHeader';
import { VERDICT_BADGE, VERDICT_BAR, VERDICT_STRIPE, VERDICT_TEXT } from './tokens';

function sentence(r: Ruling): string {
  if (r.verdict === 'BLOCK') {
    return r.blocked
      ? 'Blocked. The payload was not forwarded.'
      : 'Would block. Audit mode recorded it and let it through.';
  }
  if (r.verdict === 'WARN') return 'Forwarded with warnings.';
  return r.findings.length === 0 ? 'Allowed. No findings.' : 'Allowed. Findings are below the blocking threshold.';
}

function sourceLabel(r: Ruling): string {
  if (r.wire) {
    return `Wire event · ${r.wire.transport} · ${formatClock(r.wire.timestamp)}`;
  }
  return `Inspection · ${r.mode ?? 'enforce'}`;
}

function layerLabel(r: Ruling): string {
  const l2 = r.semantic?.executed || r.findings.some((f) => f.layer === 'layer2_semantic');
  return l2 ? 'L1 + L2' : 'L1';
}

function RiskMeter({ ruling }: { ruling: Ruling }) {
  const score = Math.max(0, Math.min(100, Math.round(ruling.riskScore)));
  const lit = Math.ceil(score / 10);
  return (
    <div
      role="meter"
      aria-label="Risk score"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={score}
      className="grid grid-cols-10 gap-[3px]"
    >
      {Array.from({ length: 10 }, (_, i) => (
        <span key={i} className={`h-2 rounded-[1px] ${i < lit ? VERDICT_BAR[ruling.verdict] : 'bg-track'}`} />
      ))}
    </div>
  );
}

function SemanticLine({ ruling }: { ruling: Ruling }) {
  if (!ruling.semanticHeader) {
    return <span className="text-muted">x-mcp-guard-semantic not recorded for wire events</span>;
  }
  const degraded = ruling.semanticHeader === 'degraded';
  const provider = ruling.semantic && ruling.semantic.provider !== 'none' ? ruling.semantic.provider : null;
  return (
    <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
      <span
        className={`inline-flex items-baseline gap-1 rounded-xs border px-1.5 py-px ${
          degraded ? 'border-warn bg-warn-tint text-warn' : 'border-line bg-canvas text-ink'
        }`}
        title="x-mcp-guard-semantic response header"
      >
        <span className="text-muted">x-mcp-guard-semantic</span>
        <span className="font-semibold">{ruling.semanticHeader}</span>
        {provider && <span className="text-muted">({provider})</span>}
      </span>
      {ruling.semantic?.reason && <span className="break-words text-muted">{ruling.semantic.reason}</span>}
    </span>
  );
}

function VerdictCard({ ruling }: { ruling: Ruling }) {
  const score = Math.max(0, Math.min(100, Math.round(ruling.riskScore)));
  const cells: { label: string; value: string; tone?: string }[] = [
    { label: 'Risk', value: `${score}/100`, tone: VERDICT_TEXT[ruling.verdict] },
    { label: 'Latency', value: `${formatMs(ruling.durationMs)} ms` },
    { label: 'Layer', value: layerLabel(ruling) },
    { label: 'Findings', value: String(ruling.findings.length) },
  ];
  return (
    <article
      aria-label={`Verdict ${ruling.verdict}`}
      className={`rounded-sm border border-l-4 border-line bg-pane ${VERDICT_STRIPE[ruling.verdict]}`}
    >
      <div className="flex items-start gap-4 px-4 pt-4">
        <span
          className={`rounded-xs px-3 py-1.5 font-mono text-[22px] leading-none font-bold tracking-[0.12em] ${VERDICT_BADGE[ruling.verdict]}`}
        >
          {ruling.verdict}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-[13.5px] leading-snug font-semibold">{sentence(ruling)}</p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted">
            {ruling.serverId}
            {ruling.wire && ` · ${ruling.wire.method}${ruling.wire.toolName ? ` · ${ruling.wire.toolName}` : ''}`}
            {ruling.specimenTitle && !ruling.wire && ` · ${ruling.specimenTitle}`}
          </p>
        </div>
      </div>

      <div className="px-4 pt-4 pb-3">
        <RiskMeter ruling={ruling} />
      </div>

      <dl className="grid grid-cols-2 border-t border-line sm:grid-cols-4">
        {cells.map((c, i) => (
          <div
            key={c.label}
            className={`px-4 py-2.5 ${i > 0 ? 'sm:border-l sm:border-line' : ''} ${i % 2 === 1 ? 'border-l border-line' : ''} ${i >= 2 ? 'border-t border-line sm:border-t-0' : ''}`}
          >
            <dt className="label-caps">{c.label}</dt>
            <dd className={`mt-0.5 font-mono text-[14px] font-semibold tabular-nums ${c.tone ?? 'text-ink'}`}>{c.value}</dd>
          </div>
        ))}
      </dl>

      <div className="border-t border-line px-4 py-2 font-mono text-[11px]">
        <SemanticLine ruling={ruling} />
      </div>
    </article>
  );
}

export function RulingPane({ session, className = '' }: { session: InspectionSession; className?: string }) {
  const { ruling, run } = useStore(session);
  const running = run.status === 'running';

  return (
    <section aria-labelledby="ruling-heading" aria-busy={running} className={`flex min-h-0 flex-col bg-canvas ${className}`}>
      <SectionHeader id="ruling-heading" title="Ruling" meta={ruling ? sourceLabel(ruling) : undefined}>
        {running && <span className="font-mono text-[10.5px] text-muted">inspecting…</span>}
      </SectionHeader>

      {!ruling ? (
        <div className="p-4">
          <div className="rounded-sm border border-dashed border-line px-4 py-6">
            <p className="max-w-[44ch] text-[13px] leading-relaxed text-muted">
              {running ? 'Inspecting the specimen…' : (
                <>
                  No ruling yet. Choose a specimen and press <strong className="font-semibold text-ink">Inspect</strong>,
                  or select a row in the Wire Log to review a recorded decision.
                </>
              )}
            </p>
          </div>
        </div>
      ) : (
        <div
          className={`flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4 transition-opacity ${running ? 'opacity-50' : ''}`}
          aria-live="polite"
        >
          <VerdictCard ruling={ruling} />

          {ruling.lockfileDiff && <LockfileDiffTable diff={ruling.lockfileDiff} />}

          <section aria-labelledby="findings-heading" className="flex flex-col gap-2">
            <h3 id="findings-heading" className="label-caps mt-1 flex items-baseline gap-2 text-ink">
              Findings <span className="text-muted tabular-nums">{ruling.findings.length}</span>
            </h3>
            <FindingList
              findings={ruling.findings}
              emptyText={
                ruling.wire
                  ? 'No findings recorded for this event.'
                  : 'No findings. The payload passed canonicalization, hidden-Unicode, OWASP MCP03/MCP05 and secret-exfiltration checks.'
              }
            />
          </section>
        </div>
      )}
    </section>
  );
}
