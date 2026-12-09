import type { ReactNode } from 'react';

/** 40px pane/section header: title, optional meta, trailing actions. */
export function PaneHeader({
  id,
  title,
  meta,
  actions,
  leading,
  as: Heading = 'h2',
}: {
  id?: string;
  title: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  leading?: ReactNode;
  as?: 'h2' | 'h3';
}) {
  return (
    <div className="flex h-10 shrink-0 items-center gap-2 border-b border-line bg-pane px-3">
      {leading}
      <Heading id={id} className="text-[13px] font-semibold">
        {title}
      </Heading>
      {meta !== undefined && <span className="truncate text-[12px] text-muted">{meta}</span>}
      {actions && <div className="ml-auto flex shrink-0 items-center gap-0.5">{actions}</div>}
    </div>
  );
}
