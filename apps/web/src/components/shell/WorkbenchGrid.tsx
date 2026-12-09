import { useEffect, type CSSProperties, type ReactNode } from 'react';
import { LAYOUT_LIMITS, WorkbenchLayout } from '../../domain/WorkbenchLayout';
import { useStore } from '../../hooks/useStore';
import { Splitter } from '../ui/Splitter';
import { CollapsedRail } from './CollapsedRail';

/**
 * Desktop: [left rail | centre | right pane], outer columns resizable and
 * collapsible. Mobile: a single stacked column (collapse does not apply).
 */
export function WorkbenchGrid({
  layout,
  leftTop,
  leftBottom,
  center,
  right,
}: {
  layout: WorkbenchLayout;
  leftTop: (className: string) => ReactNode;
  leftBottom: (className: string) => ReactNode;
  center: (className: string) => ReactNode;
  right: (className: string) => ReactNode;
}) {
  const snapshot = useStore(layout);
  const { leftCollapsed, rightCollapsed } = snapshot;
  const left = WorkbenchLayout.widthOf(snapshot, 'left');
  const rightW = WorkbenchLayout.widthOf(snapshot, 'right');

  // Keep the centre usable when the window shrinks below the saved widths.
  useEffect(() => {
    const fit = () => {
      if (window.innerWidth < 1024) return;
      const s = layout.getSnapshot();
      if (!s.rightCollapsed) layout.setRightWidth(s.rightWidth, window.innerWidth);
      if (!s.leftCollapsed) layout.setLeftWidth(s.leftWidth, window.innerWidth);
    };
    fit();
    window.addEventListener('resize', fit);
    return () => window.removeEventListener('resize', fit);
  }, [layout]);

  const vars = { '--left': `${left}px`, '--right': `${rightW}px` } as CSSProperties;
  const hideLeft = leftCollapsed ? 'lg:hidden' : '';
  const hideRight = rightCollapsed ? 'lg:hidden' : '';

  return (
    <main
      style={vars}
      className="relative grid flex-1 grid-cols-1 gap-px bg-line lg:min-h-0 lg:grid-cols-[var(--left)_minmax(0,1fr)_var(--right)] lg:grid-rows-[auto_minmax(0,1fr)]"
    >
      {leftTop(`lg:col-start-1 lg:row-start-1 lg:max-h-[55vh] lg:overflow-y-auto ${hideLeft}`)}
      {center('lg:col-start-2 lg:row-span-2 lg:row-start-1')}
      {right(`lg:col-start-3 lg:row-span-2 lg:row-start-1 ${hideRight}`)}
      {leftBottom(`max-h-[60vh] lg:col-start-1 lg:row-start-2 lg:max-h-none ${hideLeft}`)}

      {leftCollapsed && (
        <CollapsedRail side="left" title="Specimens & Wire Log" onExpand={() => layout.togglePane('left')} className="lg:col-start-1 lg:row-span-2 lg:row-start-1" />
      )}
      {rightCollapsed && (
        <CollapsedRail side="right" title="Ruling" onExpand={() => layout.togglePane('right')} className="lg:col-start-3 lg:row-span-2 lg:row-start-1" />
      )}

      {!leftCollapsed && (
        <Splitter
          label="Resize left panel"
          controls="specimen-pane"
          value={snapshot.leftWidth}
          min={LAYOUT_LIMITS.left.min}
          max={LAYOUT_LIMITS.left.max}
          direction={1}
          onResize={(px) => layout.setLeftWidth(px, window.innerWidth)}
          onReset={() => layout.resetWidths()}
          style={{ left: `calc(${left}px + 0.5px)` }}
        />
      )}
      {!rightCollapsed && (
        <Splitter
          label="Resize ruling panel"
          controls="ruling-pane"
          value={snapshot.rightWidth}
          min={LAYOUT_LIMITS.right.min}
          max={LAYOUT_LIMITS.right.max}
          direction={-1}
          onResize={(px) => layout.setRightWidth(px, window.innerWidth)}
          onReset={() => layout.resetWidths()}
          style={{ left: `calc(100% - ${rightW}px - 0.5px)` }}
        />
      )}
    </main>
  );
}
