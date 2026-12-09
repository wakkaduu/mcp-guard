import { useMemo } from 'react';

/**
 * Dark code editor with a line-number gutter that stays aligned under soft-wrap.
 * A transparent mirror of the text (one block per logical line) shares a grid cell
 * with the textarea, so it sizes the editor and places each number on the first
 * visual row of its line. The textarea grows to content; the well scrolls both.
 */
export function CodeWell({
  id,
  value,
  onChange,
  wrap,
  errorLine,
  describedBy,
}: {
  id: string;
  value: string;
  onChange: (next: string) => void;
  wrap: boolean;
  /** 1-based line to mark in the gutter (JSON syntax error). */
  errorLine?: number | null;
  describedBy?: string;
}) {
  const lines = useMemo(() => value.split('\n'), [value]);
  const textFlow = wrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre';
  const metrics = 'font-mono text-[12.5px] leading-[1.65] tracking-normal';

  return (
    <div className="code-well on-dark relative min-h-[420px] flex-1 overflow-auto bg-code focus-within:outline-2 focus-within:-outline-offset-2 focus-within:outline-code-muted lg:min-h-0">
      <div className={`grid min-h-full grid-cols-[52px_minmax(0,1fr)] ${wrap ? '' : 'w-max min-w-full'}`}>
        <div aria-hidden="true" className="border-r border-code-line bg-code-gutter" />
        <div className="grid py-3">
          <div
            aria-hidden="true"
            className={`pointer-events-none col-start-1 row-start-1 select-none ${metrics} ${textFlow} text-transparent`}
          >
            {lines.map((line, i) => {
              const isError = errorLine === i + 1;
              return (
                <div key={i} className={`relative pr-5 pl-4 ${isError ? 'bg-block/15' : ''}`}>
                  <span
                    className={`absolute top-0 right-full w-[52px] pr-3 text-right tabular-nums ${
                      isError ? 'font-semibold text-rail-danger' : 'text-code-muted'
                    }`}
                  >
                    {i + 1}
                  </span>
                  {line.length > 0 ? line : ' '}
                </div>
              );
            })}
          </div>
          <textarea
            id={id}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            wrap={wrap ? 'soft' : 'off'}
            aria-describedby={describedBy}
            aria-invalid={errorLine ? true : undefined}
            className={`col-start-1 row-start-1 h-full w-full resize-none overflow-hidden bg-transparent pr-5 pl-4 ${metrics} ${textFlow} text-code-text caret-rail-text focus:outline-none`}
          />
        </div>
      </div>
    </div>
  );
}

/** Best-effort line number from a `JSON.parse` error message across engines. */
export function jsonErrorLine(message: string, text: string): number | null {
  const line = /line (\d+)/i.exec(message);
  if (line?.[1]) return Number(line[1]);
  const pos = /position (\d+)/i.exec(message);
  if (pos?.[1]) {
    const offset = Math.min(Number(pos[1]), text.length);
    return text.slice(0, offset).split('\n').length;
  }
  return null;
}
