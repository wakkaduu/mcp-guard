import { useMemo } from 'react';

/**
 * Dark code editor with a line-number gutter that stays aligned under soft-wrap.
 * A transparent mirror of the text (one block per logical line) sits in the same
 * grid cell as the textarea, so it sizes the editor and positions each number at
 * the first visual row of its line. The textarea grows to content; the outer
 * well scrolls both together.
 */
export function CodeWell({
  id,
  value,
  onChange,
  wrap,
}: {
  id: string;
  value: string;
  onChange: (next: string) => void;
  wrap: boolean;
}) {
  const lines = useMemo(() => value.split('\n'), [value]);
  const textFlow = wrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre';
  const metrics = 'font-mono text-[12px] leading-[1.65] tracking-normal';

  return (
    <div className="code-well relative min-h-[420px] flex-1 overflow-auto bg-code focus-within:outline-2 focus-within:-outline-offset-2 focus-within:outline-[#5b6475] lg:min-h-0">
      <div className={`grid min-h-full grid-cols-[48px_minmax(0,1fr)] ${wrap ? '' : 'w-max min-w-full'}`}>
        <div aria-hidden="true" className="border-r border-[#2f3440] bg-code-gutter" />
        <div className="grid py-3">
          <div aria-hidden="true" className={`pointer-events-none col-start-1 row-start-1 select-none ${metrics} ${textFlow} text-transparent`}>
            {lines.map((line, i) => (
              <div key={i} className="relative pr-5 pl-4">
                <span className="absolute top-0 right-full w-12 pr-2.5 text-right text-code-muted tabular-nums">
                  {i + 1}
                </span>
                {line.length > 0 ? line : ' '}
              </div>
            ))}
          </div>
          <textarea
            id={id}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            wrap={wrap ? 'soft' : 'off'}
            className={`col-start-1 row-start-1 h-full w-full resize-none overflow-hidden bg-transparent pr-5 pl-4 ${metrics} ${textFlow} text-code-text caret-[#f4f5f7] focus:outline-none`}
          />
        </div>
      </div>
    </div>
  );
}
