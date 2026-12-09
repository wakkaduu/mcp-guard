import type { FindingSeverity, Verdict } from '../../lib/api';

/**
 * Class maps for semantic colours. The palette itself lives in `index.css` @theme;
 * components never hard-code colour values. Verdict and severity are the only
 * saturated colours in the system.
 */
export const VERDICT_TEXT: Record<Verdict, string> = {
  BLOCK: 'text-block',
  WARN: 'text-warn',
  ALLOW: 'text-allow',
};

export const VERDICT_PILL: Record<Verdict, string> = {
  BLOCK: 'bg-block-pill text-block',
  WARN: 'bg-warn-pill text-warn',
  ALLOW: 'bg-allow-pill text-allow',
};

export const VERDICT_SOLID: Record<Verdict, string> = {
  BLOCK: 'bg-block text-pane',
  WARN: 'bg-warn text-pane',
  ALLOW: 'bg-allow text-pane',
};

export const VERDICT_FILL: Record<Verdict, string> = {
  BLOCK: 'bg-block',
  WARN: 'bg-warn',
  ALLOW: 'bg-allow',
};

export const VERDICT_EDGE: Record<Verdict, string> = {
  BLOCK: 'border-l-block',
  WARN: 'border-l-warn',
  ALLOW: 'border-l-allow',
};

export const SEVERITY_BADGE: Record<FindingSeverity, string> = {
  CRITICAL: 'bg-block text-pane',
  HIGH: 'bg-block-pill text-block',
  MEDIUM: 'bg-warn-pill text-warn',
  LOW: 'bg-track text-muted',
  INFO: 'bg-track text-muted',
};

export const SEVERITY_EDGE: Record<FindingSeverity, string> = {
  CRITICAL: 'border-l-block',
  HIGH: 'border-l-block',
  MEDIUM: 'border-l-warn',
  LOW: 'border-l-line-strong',
  INFO: 'border-l-line-strong',
};
