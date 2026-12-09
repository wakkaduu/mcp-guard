/** Small stroke icons. Decorative: always aria-hidden; the control carries the name. */

const base = { fill: 'none', stroke: 'currentColor', strokeLinecap: 'round', strokeLinejoin: 'round' } as const;

export function Chevron({ open, className = '' }: { open: boolean; className?: string }) {
  return (
    <svg viewBox="0 0 12 12" width="12" height="12" aria-hidden="true" className={`shrink-0 transition-transform duration-150 ${open ? 'rotate-90' : ''} ${className}`}>
      <path d="M4.5 2.5 8 6l-3.5 3.5" {...base} strokeWidth="1.5" />
    </svg>
  );
}

/** Panel toggle: arrow points the way the panel will move. */
export function PanelIcon({ side, collapsed }: { side: 'left' | 'right'; collapsed: boolean }) {
  const pointsLeft = (side === 'left') !== collapsed;
  return (
    <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
      <rect x="2" y="2.5" width="12" height="11" rx="1.5" {...base} strokeWidth="1.2" />
      <path d={side === 'left' ? 'M6 2.5v11' : 'M10 2.5v11'} {...base} strokeWidth="1.2" />
      <path d={pointsLeft ? 'M9.5 6.5 8 8l1.5 1.5' : 'M6.5 6.5 8 8 6.5 9.5'} transform={side === 'left' ? 'translate(1.5 0)' : 'translate(-1.5 0)'} {...base} strokeWidth="1.3" />
    </svg>
  );
}

export function InfoIcon() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
      <circle cx="8" cy="8" r="6.25" {...base} strokeWidth="1.3" />
      <path d="M8 7.25v3.5M8 5.1v.05" {...base} strokeWidth="1.5" />
    </svg>
  );
}
