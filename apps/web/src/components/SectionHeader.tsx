import type { ReactNode } from 'react';

export function SectionHeader({
  id,
  title,
  meta,
  children,
}: {
  id?: string;
  title: string;
  meta?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="flex h-8 shrink-0 items-center gap-2 border-b border-line bg-pane px-3">
      <h2 id={id} className="label-caps text-ink">
        {title}
      </h2>
      {meta !== undefined && <span className="font-mono text-[10.5px] text-muted tabular-nums">{meta}</span>}
      {children && <div className="ml-auto flex items-center gap-2">{children}</div>}
    </div>
  );
}

export function VerdictTag({ verdict, className = '' }: { verdict: 'ALLOW' | 'WARN' | 'BLOCK'; className?: string }) {
  const tone =
    verdict === 'BLOCK'
      ? 'border-block text-block'
      : verdict === 'WARN'
        ? 'border-warn text-warn'
        : 'border-allow text-allow';
  return (
    <span
      className={`inline-flex h-[18px] w-[46px] shrink-0 items-center justify-center rounded-xs border font-mono text-[10px] font-semibold tracking-wider ${tone} ${className}`}
    >
      {verdict}
    </span>
  );
}
