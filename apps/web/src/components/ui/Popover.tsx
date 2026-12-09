import { useCallback, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { useDismiss } from '../../hooks/useDismiss';
import { InfoIcon } from './Icon';

interface TriggerProps {
  'aria-expanded': boolean;
  'aria-controls': string;
  onClick: () => void;
}

/**
 * Click-to-open contextual panel. Closes on Escape or outside press.
 * The trigger is a render prop so callers keep full control of its look.
 */
export function Popover({
  label,
  trigger,
  children,
  align = 'start',
  width = 300,
  tone = 'light',
}: {
  label: string;
  trigger: (props: TriggerProps) => ReactNode;
  children: ReactNode;
  align?: 'start' | 'end';
  width?: number;
  tone?: 'light' | 'dark';
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const root = useRef<HTMLSpanElement>(null);
  const refs = useMemo(() => [root], []);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(open, refs, close);

  return (
    <span ref={root} className="relative inline-flex">
      {trigger({ 'aria-expanded': open, 'aria-controls': id, onClick: () => setOpen((o) => !o) })}
      {open && (
        <div
          id={id}
          role="dialog"
          aria-label={label}
          style={{ width }}
          className={`absolute top-full z-40 mt-1.5 max-w-[calc(100vw-24px)] rounded-sm border p-3 text-left text-[12.5px] leading-relaxed font-normal tracking-normal normal-case ${
            align === 'end' ? 'right-0' : 'left-0'
          } ${tone === 'dark' ? 'on-dark border-rail-line bg-rail-chip text-rail-text' : 'border-line-strong bg-pane text-ink'}`}
        >
          {children}
        </div>
      )}
    </span>
  );
}

/** "i" button revealing secondary context. */
export function InfoTip({ label, children, align = 'start', width }: { label: string; children: ReactNode; align?: 'start' | 'end'; width?: number }) {
  return (
    <Popover
      label={label}
      align={align}
      {...(width ? { width } : {})}
      trigger={(p) => (
        <button
          type="button"
          {...p}
          aria-label={label}
          title={label}
          className="inline-flex h-6 w-6 items-center justify-center rounded-xs text-muted hover:bg-track hover:text-ink"
        >
          <InfoIcon />
        </button>
      )}
    >
      {children}
    </Popover>
  );
}
