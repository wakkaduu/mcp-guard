import type { FindingSeverity, Verdict } from '../lib/api';

/** Verdict signals are the only colour in the system. */
export const VERDICT_TEXT: Record<Verdict, string> = {
  BLOCK: 'text-block',
  WARN: 'text-warn',
  ALLOW: 'text-allow',
};

export const VERDICT_STAMP: Record<Verdict, string> = {
  BLOCK: 'border-block bg-block-tint text-block',
  WARN: 'border-warn bg-warn-tint text-warn',
  ALLOW: 'border-allow bg-allow-tint text-allow',
};

export const VERDICT_FILL: Record<Verdict, string> = {
  BLOCK: 'bg-block',
  WARN: 'bg-warn',
  ALLOW: 'bg-allow',
};

export const SEVERITY_TAG: Record<FindingSeverity, string> = {
  CRITICAL: 'border-block bg-block text-pane',
  HIGH: 'border-block text-block',
  MEDIUM: 'border-warn text-warn',
  LOW: 'border-line text-muted',
  INFO: 'border-line text-muted',
};

export const SEVERITY_RANK: Record<FindingSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export const VERDICT_PILL: Record<Verdict, string> = {
  BLOCK: 'bg-block-pill text-block',
  WARN: 'bg-warn-pill text-warn',
  ALLOW: 'bg-allow-pill text-allow',
};

export const VERDICT_BAR: Record<Verdict, string> = {
  BLOCK: 'bg-block',
  WARN: 'bg-warn',
  ALLOW: 'bg-allow',
};

export const VERDICT_STRIPE: Record<Verdict, string> = {
  BLOCK: 'border-l-block',
  WARN: 'border-l-warn',
  ALLOW: 'border-l-allow',
};

export const VERDICT_BADGE: Record<Verdict, string> = {
  BLOCK: 'bg-block text-pane',
  WARN: 'bg-warn text-pane',
  ALLOW: 'bg-allow text-pane',
};
