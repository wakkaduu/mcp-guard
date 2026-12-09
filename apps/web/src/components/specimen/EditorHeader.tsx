import type { SyntaxState } from '../../domain/InspectionSession';

/** Code-well header: endpoint, syntax state (only when wrong), editor actions. */
export function EditorHeader({
  syntax,
  errorLine,
  dirty,
  wrap,
  onToggleWrap,
  onFormat,
  onReset,
}: {
  syntax: SyntaxState;
  errorLine: number | null;
  dirty: boolean;
  wrap: boolean;
  onToggleWrap: () => void;
  onFormat: () => void;
  onReset: () => void;
}) {
  const actions = [
    { label: 'Wrap', onClick: onToggleWrap, pressed: wrap as boolean | undefined, disabled: false, title: 'Soft-wrap long lines' },
    { label: 'Format', onClick: onFormat, pressed: undefined, disabled: !syntax.ok, title: syntax.ok ? 'Pretty-print JSON' : 'Fix the JSON first' },
    { label: 'Reset', onClick: onReset, pressed: undefined, disabled: !dirty, title: 'Restore the preset payload' },
  ];

  return (
    <div className="on-dark flex h-9 shrink-0 items-center gap-3 border-b border-code-line bg-code-header px-4">
      <label htmlFor="specimen-editor" className="truncate font-mono text-[11.5px] text-code-muted">
        POST /api/inspect
      </label>
      <span id="specimen-syntax" role="status" className="truncate text-[11.5px] font-medium text-rail-danger" title={syntax.ok ? undefined : syntax.message}>
        {syntax.ok ? '' : `Invalid JSON${errorLine ? ` · line ${errorLine}` : ''}`}
      </span>
      <div className="ml-auto flex shrink-0 items-center gap-0.5">
        {actions.map((a) => (
          <button
            key={a.label}
            type="button"
            onClick={a.onClick}
            aria-pressed={a.pressed}
            disabled={a.disabled}
            title={a.title}
            className={`inline-flex h-6 items-center rounded-xs px-2 text-[12px] font-medium disabled:opacity-35 ${
              a.pressed ? 'bg-code-line text-code-text' : 'text-code-muted hover:bg-code-line hover:text-code-text'
            }`}
          >
            {a.label}
          </button>
        ))}
      </div>
    </div>
  );
}
