/** 2px indeterminate progress line for in-flight requests. */
export function ProgressLine({ active, label }: { active: boolean; label: string }) {
  if (!active) return null;
  return (
    <div role="progressbar" aria-label={label} className="relative h-0.5 w-full shrink-0 overflow-hidden bg-track">
      <span className="absolute inset-y-0 left-0 w-2/5 animate-progress bg-ink" />
    </div>
  );
}
