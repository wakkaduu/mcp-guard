import { useEffect, useMemo, useState } from 'react';
import type { InspectionSession } from '../domain/InspectionSession';
import { useStore } from '../hooks/useStore';
import type { EngineMode } from '../lib/api';
import { pad2 } from '../lib/format';
import { CodeWell } from './CodeWell';
import { VERDICT_TEXT } from './tokens';

const MODES: readonly EngineMode[] = ['enforce', 'audit'];

function useShortcutLabel(): string {
  return useMemo(() => {
    const platform = typeof navigator === 'undefined' ? '' : navigator.platform || navigator.userAgent;
    return /Mac|iPhone|iPad/i.test(platform) ? '⌘↵' : 'Ctrl ↵';
  }, []);
}

export function SpecimenPane({ session, className = '' }: { session: InspectionSession; className?: string }) {
  const { specimen, hidden, run } = useStore(session);
  const running = run.status === 'running';
  const shortcut = useShortcutLabel();
  const dirty = specimen.text !== specimen.pristineText;
  const [wrap, setWrap] = useState(true);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
        e.preventDefault();
        void session.inspect();
      } else if (e.key === 'Escape' && session.getSnapshot().run.status === 'running') {
        session.cancel();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [session]);

  return (
    <section aria-labelledby="specimen-title" className={`flex min-h-0 flex-col bg-pane ${className}`}>
      <div className="border-b border-line px-5 pt-4 pb-3">
        <p className="label-caps">
          Specimen {pad2(specimen.index)} · {specimen.category} · expects{' '}
          <span className={VERDICT_TEXT[specimen.expectedVerdict]}>{specimen.expectedVerdict}</span>
        </p>
        <h2 id="specimen-title" className="mt-1 text-[17px] leading-snug font-semibold">
          {specimen.title}
        </h2>
        <p className="mt-1 max-w-[72ch] text-[12.5px] leading-relaxed text-muted">{specimen.summary}</p>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-5 py-2">
        <div role="group" aria-label="Engine mode" className="inline-flex gap-0.5 rounded-sm bg-track p-0.5">
          {MODES.map((m) => {
            const active = specimen.mode === m;
            return (
              <button
                key={m}
                type="button"
                aria-pressed={active}
                onClick={() => session.setMode(m)}
                className={`h-6 rounded-xs border px-2.5 font-mono text-[10.5px] font-medium tracking-[0.08em] uppercase ${
                  active ? 'border-line bg-pane text-ink' : 'border-transparent text-muted hover:text-ink'
                }`}
              >
                {m}
              </button>
            );
          })}
        </div>

        <label className="inline-flex cursor-pointer items-center gap-2 select-none" title="Layer 2 semantic classifier">
          <input
            type="checkbox"
            checked={specimen.enableSemantic}
            onChange={(e) => session.setEnableSemantic(e.target.checked)}
            className="h-3.5 w-3.5 accent-ink"
          />
          <span className="font-mono text-[11px] font-medium tracking-[0.08em]">L2</span>
          <span className="text-[12px] text-muted">semantic</span>
        </label>

        <div className="ml-auto flex items-center gap-3">
          {running && (
            <button
              type="button"
              onClick={() => session.cancel()}
              className="font-mono text-[11px] text-muted hover:text-ink hover:underline"
            >
              Cancel · Esc
            </button>
          )}
          <button
            type="button"
            onClick={() => void session.inspect()}
            disabled={running}
            aria-keyshortcuts="Meta+Enter Control+Enter"
            className="inline-flex h-9 items-center gap-3 rounded-sm bg-rail pr-2 pl-4 text-[13px] font-semibold text-rail-text transition-transform duration-150 hover:-translate-y-px hover:bg-ink-hover active:translate-y-0 disabled:cursor-progress disabled:opacity-70 disabled:hover:translate-y-0"
          >
            <span>{running ? 'Inspecting…' : 'Inspect'}</span>
            <kbd className="rounded-xs border border-[#3a3f4b] bg-rail-chip px-1.5 py-px font-mono text-[10.5px] font-medium text-rail-muted">
              {shortcut}
            </kbd>
          </button>
        </div>
      </div>

      <div className="flex h-8 shrink-0 items-center gap-3 border-b border-[#262a34] bg-[#1b1e25] px-4">
        <label htmlFor="specimen-editor" className="truncate whitespace-nowrap font-mono text-[10.5px] font-medium tracking-[0.12em] text-code-muted uppercase">
          Request · POST /api/inspect
        </label>
        {dirty && (
          <span className="rounded-xs bg-code-gutter px-1.5 font-mono text-[10px] text-code-text">edited</span>
        )}
        <div className="ml-auto flex items-center gap-1 font-mono text-[11px]">
          {[
            { label: 'Wrap', onClick: () => setWrap((w) => !w), pressed: wrap, disabled: false },
            { label: 'Format', onClick: () => session.formatJson(), pressed: undefined, disabled: false },
            { label: 'Reset', onClick: () => session.resetToPreset(), pressed: undefined, disabled: !dirty },
          ].map((b) => (
            <button
              key={b.label}
              type="button"
              onClick={b.onClick}
              aria-pressed={b.pressed}
              disabled={b.disabled}
              className={`rounded-xs px-2 py-0.5 focus-visible:outline-code-text disabled:opacity-35 ${
                b.pressed ? 'bg-code-gutter text-code-text' : 'text-code-muted hover:bg-code-gutter hover:text-code-text'
              }`}
            >
              {b.label}
            </button>
          ))}
        </div>
      </div>

      <CodeWell id="specimen-editor" value={specimen.text} onChange={(t) => session.editText(t)} wrap={wrap} />

      {hidden.count > 0 && (
        <div role="status" className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-t border-warn bg-warn-tint px-5 py-2">
          <span className="font-mono text-[10.5px] font-semibold tracking-[0.1em] text-warn uppercase">Hidden Unicode</span>
          <span className="text-[12px]">
            <strong className="font-semibold tabular-nums">{hidden.count}</strong> invisible code points in this buffer
          </span>
          <span className="font-mono text-[11px] text-muted">
            {hidden.samples.join(' ')}
            {hidden.count > hidden.samples.length ? ' …' : ''}
          </span>
        </div>
      )}

      {run.status === 'error' && (
        <div role="alert" className="border-t border-block bg-block-tint px-5 py-2 font-mono text-[12px] text-block">
          {run.message}
        </div>
      )}
    </section>
  );
}
