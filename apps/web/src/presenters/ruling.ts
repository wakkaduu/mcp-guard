import type { Ruling } from '../domain/InspectionSession';
import { formatClock } from '../lib/format';
import { severityBreakdown, SEVERITY_LABEL, threatNames } from './findings';

/** Pure view helpers for a Ruling. No React, no I/O. */

export function riskOf(ruling: Ruling): number {
  return Math.max(0, Math.min(100, Math.round(ruling.riskScore)));
}

/** What happened to the payload, in a few words. */
export function outcome(ruling: Ruling): string {
  switch (ruling.verdict) {
    case 'BLOCK':
      return ruling.blocked ? 'Blocked · not forwarded' : 'Would block · forwarded in audit mode';
    case 'WARN':
      return 'Forwarded with warnings';
    case 'ALLOW':
      return 'Allowed';
  }
}

/** One-line threat summary, e.g. "5 critical · Hidden Unicode, Tool poisoning". */
export function threatSummary(ruling: Ruling): string {
  if (ruling.findings.length === 0) return 'No threats detected';
  const counts = severityBreakdown(ruling.findings)
    .map(({ severity, count }) => `${count} ${SEVERITY_LABEL[severity].toLowerCase()}`)
    .join(', ');
  const names = threatNames(ruling.findings);
  const shown = names.slice(0, 3).join(', ');
  const more = names.length > 3 ? ` +${names.length - 3}` : '';
  return `${counts} · ${shown}${more}`;
}

export function sourceLabel(ruling: Ruling): string {
  if (ruling.wire) return `Wire event · ${ruling.wire.transport} · ${formatClock(ruling.wire.timestamp)}`;
  return 'Inspection';
}

export function layersUsed(ruling: Ruling): string {
  const l2 = ruling.semantic?.executed || ruling.findings.some((f) => f.layer === 'layer2_semantic');
  return l2 ? 'L1 + L2' : 'L1 only';
}

/** Secondary facts shown on demand under "Details". */
export function rulingDetails(ruling: Ruling): { label: string; value: string; mono?: boolean }[] {
  const rows: { label: string; value: string; mono?: boolean }[] = [
    { label: 'Server', value: ruling.serverId, mono: true },
    { label: 'Source', value: sourceLabel(ruling) },
  ];
  if (ruling.mode) rows.push({ label: 'Mode', value: ruling.mode === 'audit' ? 'Audit' : 'Enforce' });
  if (ruling.wire) {
    rows.push({
      label: 'Call',
      value: `${ruling.wire.method}${ruling.wire.toolName ? ` · ${ruling.wire.toolName}` : ''}`,
      mono: true,
    });
    rows.push({ label: 'Direction', value: ruling.wire.direction, mono: true });
  }
  if (ruling.specimenTitle && !ruling.wire) rows.push({ label: 'Specimen', value: ruling.specimenTitle });
  rows.push({ label: 'Layers', value: layersUsed(ruling) });
  rows.push({ label: 'Findings', value: String(ruling.findings.length), mono: true });
  if (ruling.semanticHeader) {
    const provider = ruling.semantic && ruling.semantic.provider !== 'none' ? ` (${ruling.semantic.provider})` : '';
    rows.push({ label: 'x-mcp-guard-semantic', value: `${ruling.semanticHeader}${provider}`, mono: true });
  }
  if (ruling.semantic?.reason) rows.push({ label: 'Semantic note', value: ruling.semantic.reason, mono: true });
  return rows;
}
