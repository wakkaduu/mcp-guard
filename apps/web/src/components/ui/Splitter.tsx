import { useRef, type CSSProperties, type KeyboardEvent, type PointerEvent } from 'react';

/**
 * Vertical resize handle between two panes. Pointer drag, arrow keys (Shift for
 * larger steps), Home/End for limits, Enter or double-click to reset.
 * `direction` says which way a positive drag grows the controlled pane.
 */
export function Splitter({
  label,
  controls,
  value,
  min,
  max,
  direction,
  onResize,
  onReset,
  style,
}: {
  label: string;
  controls: string;
  value: number;
  min: number;
  max: number;
  direction: 1 | -1;
  onResize: (next: number) => void;
  onReset: () => void;
  style?: CSSProperties;
}) {
  const drag = useRef<{ x: number; start: number } | null>(null);

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    drag.current = { x: e.clientX, start: value };
    document.body.classList.add('is-resizing');
  };
  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!drag.current) return;
    onResize(drag.current.start + (e.clientX - drag.current.x) * direction);
  };
  const end = (e: PointerEvent<HTMLDivElement>) => {
    if (!drag.current) return;
    drag.current = null;
    document.body.classList.remove('is-resizing');
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
  };
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 64 : 16;
    const keys: Record<string, () => void> = {
      ArrowLeft: () => onResize(value - step * direction),
      ArrowRight: () => onResize(value + step * direction),
      Home: () => onResize(min),
      End: () => onResize(max),
      Enter: onReset,
    };
    const action = keys[e.key];
    if (action) {
      e.preventDefault();
      action();
    }
  };

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={label}
      aria-controls={controls}
      aria-valuenow={value}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      title={`${label}. Drag or use arrow keys; double-click to reset.`}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={end}
      onPointerCancel={end}
      onDoubleClick={onReset}
      onKeyDown={onKeyDown}
      style={style}
      className="group absolute inset-y-0 z-20 hidden w-[9px] -translate-x-1/2 cursor-col-resize touch-none justify-center focus-visible:outline-none lg:flex"
    >
      <span className="h-full w-px bg-transparent transition-colors group-hover:bg-line-strong group-focus-visible:w-0.5 group-focus-visible:bg-ink group-active:w-0.5 group-active:bg-ink" />
    </div>
  );
}
