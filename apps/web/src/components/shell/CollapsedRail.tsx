import { PanelIcon } from '../ui/Icon';

/** Slim desktop rail shown in place of a collapsed pane. */
export function CollapsedRail({
  side,
  title,
  onExpand,
  className = '',
}: {
  side: 'left' | 'right';
  title: string;
  onExpand: () => void;
  className?: string;
}) {
  return (
    <div className={`hidden flex-col items-center bg-canvas py-1.5 lg:flex ${className}`}>
      <button
        type="button"
        onClick={onExpand}
        aria-label={`Expand ${title}`}
        title={`Expand ${title}`}
        className="flex w-8 flex-col items-center gap-3 rounded-xs py-2 text-muted hover:bg-pane hover:text-ink"
      >
        <PanelIcon side={side} collapsed />
        <span className="text-[12px] font-semibold [writing-mode:vertical-rl]">{title}</span>
      </button>
    </div>
  );
}
