import { useId, useState, type ReactNode } from 'react';
import { Chevron } from './Icon';

/**
 * Show/hide section. Uncontrolled by default; pass `open` + `onOpenChange` to
 * control it (e.g. "Expand all"). Closed content is not rendered.
 */
export function Disclosure({
  summary,
  children,
  defaultOpen = false,
  open: controlledOpen,
  onOpenChange,
  className = '',
  summaryClassName = '',
  bodyClassName = '',
}: {
  summary: ReactNode;
  children: ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  className?: string;
  summaryClassName?: string;
  bodyClassName?: string;
}) {
  const [localOpen, setLocalOpen] = useState(defaultOpen);
  const open = controlledOpen ?? localOpen;
  const bodyId = useId();
  const toggle = () => {
    const next = !open;
    if (controlledOpen === undefined) setLocalOpen(next);
    onOpenChange?.(next);
  };

  return (
    <div className={className}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={toggle}
        className={`flex w-full items-center gap-2 text-left ${summaryClassName}`}
      >
        <Chevron open={open} className="text-muted" />
        {summary}
      </button>
      {open && (
        <div id={bodyId} className={bodyClassName}>
          {children}
        </div>
      )}
    </div>
  );
}
