import type { ButtonHTMLAttributes, ReactNode } from 'react';

type Props = ButtonHTMLAttributes<HTMLButtonElement>;

/** Quiet text action. 24px minimum target (WCAG 2.2, 2.5.8). */
export function GhostButton({ className = '', type = 'button', ...props }: Props) {
  return (
    <button
      type={type}
      {...props}
      className={`inline-flex h-6 items-center gap-1 rounded-xs px-2 text-[12px] font-medium text-muted hover:bg-track hover:text-ink disabled:pointer-events-none disabled:opacity-40 ${className}`}
    />
  );
}

/** Square icon-only button; `label` becomes the accessible name and tooltip. */
export function IconButton({ label, children, className = '', type = 'button', ...props }: Props & { label: string; children: ReactNode }) {
  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      {...props}
      className={`inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-xs text-muted hover:bg-track hover:text-ink disabled:opacity-40 ${className}`}
    >
      {children}
    </button>
  );
}

/** Outlined secondary action. */
export function OutlineButton({ className = '', type = 'button', ...props }: Props) {
  return (
    <button
      type={type}
      {...props}
      className={`inline-flex h-7 items-center rounded-xs border border-ink px-2.5 text-[12px] font-semibold hover:bg-ink hover:text-pane disabled:opacity-50 ${className}`}
    />
  );
}

export function Kbd({ children, tone = 'light' }: { children: ReactNode; tone?: 'light' | 'dark' }) {
  return (
    <kbd
      className={`rounded-xs border px-1.5 py-px font-mono text-[11px] font-medium ${
        tone === 'dark' ? 'border-code-line bg-rail-chip text-rail-muted' : 'border-line bg-sunken text-muted'
      }`}
    >
      {children}
    </kbd>
  );
}
