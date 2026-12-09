import type { DetectionLayer, FindingSeverity, SecurityFinding, SecurityFindingCode } from '../lib/api';

/** Pure view helpers for findings. No React, no I/O. */

export const SEVERITY_ORDER: readonly FindingSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const SEVERITY_LABEL: Record<FindingSeverity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  INFO: 'Info',
};

/** Short human name for each threat class, used in summaries. */
export const THREAT_NAME: Record<SecurityFindingCode, string> = {
  TOOL_POISONING_MCP03: 'Tool poisoning',
  RUG_PULL_MUTATION: 'Rug-pull mutation',
  UNICODE_INJECTION: 'Hidden Unicode',
  CROSS_SERVER_SHADOWING: 'Tool shadowing',
  PATH_TRAVERSAL_CWE22: 'Path traversal',
  COMMAND_INJECTION_MCP05: 'Command injection',
  SECRET_EXFILTRATION: 'Secret exfiltration',
};

export const LAYER_NAME: Record<DetectionLayer, string> = {
  layer1_deterministic: 'Layer 1 · deterministic',
  layer2_semantic: 'Layer 2 · semantic',
};

export interface IndexedFinding {
  readonly finding: SecurityFinding;
  /** Position in the server's original list; stable identity within a ruling. */
  readonly index: number;
}

const RANK = Object.fromEntries(SEVERITY_ORDER.map((s, i) => [s, i])) as Record<FindingSeverity, number>;

/** Most severe first; ties keep server order. */
export function sortBySeverity(findings: readonly SecurityFinding[]): IndexedFinding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => RANK[a.finding.severity] - RANK[b.finding.severity] || a.index - b.index);
}

export function countBySeverity(findings: readonly SecurityFinding[]): Map<FindingSeverity, number> {
  const counts = new Map<FindingSeverity, number>();
  for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  return counts;
}

/** Severities present, most severe first, with counts. */
export function severityBreakdown(findings: readonly SecurityFinding[]): { severity: FindingSeverity; count: number }[] {
  const counts = countBySeverity(findings);
  return SEVERITY_ORDER.filter((s) => counts.has(s)).map((severity) => ({ severity, count: counts.get(severity) ?? 0 }));
}

/** Distinct threat names in severity order, e.g. "Hidden Unicode, Tool poisoning". */
export function threatNames(findings: readonly SecurityFinding[]): string[] {
  const names: string[] = [];
  for (const { finding } of sortBySeverity(findings)) {
    const name = THREAT_NAME[finding.code] ?? finding.code;
    if (!names.includes(name)) names.push(name);
  }
  return names;
}

export function rationaleOf(finding: SecurityFinding): string | null {
  const r = finding.evidence?.['rationale'];
  return typeof r === 'string' && r.length > 0 ? r : null;
}

export function evidenceFieldCount(finding: SecurityFinding): number {
  return finding.evidence ? Object.keys(finding.evidence).length : 0;
}
