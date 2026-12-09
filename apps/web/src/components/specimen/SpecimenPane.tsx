import { useState } from 'react';
import type { InspectionSession } from '../../domain/InspectionSession';
import { useInspectShortcuts } from '../../hooks/useInspectShortcuts';
import { useStore } from '../../hooks/useStore';
import { CodeWell, jsonErrorLine } from './CodeWell';
import { EditorHeader } from './EditorHeader';
import { HiddenUnicodeBar } from './HiddenUnicodeBar';
import { SpecimenHeader } from './SpecimenHeader';
import { SpecimenToolbar } from './SpecimenToolbar';

/** Composes the Specimen object view: header, run toolbar, editor, warnings. */
export function SpecimenPane({ session, className = '' }: { session: InspectionSession; className?: string }) {
  const { specimen, hidden, run, syntax } = useStore(session);
  const [wrap, setWrap] = useState(true);
  useInspectShortcuts(session);

  const running = run.status === 'running';
  const errorLine = syntax.ok ? null : jsonErrorLine(syntax.message, specimen.text);

  return (
    <section id="specimen-pane" aria-labelledby="specimen-title" className={`flex min-h-0 min-w-0 flex-col bg-pane ${className}`}>
      <SpecimenHeader specimen={specimen} />
      <SpecimenToolbar session={session} specimen={specimen} running={running} />
      <EditorHeader
        syntax={syntax}
        errorLine={errorLine}
        dirty={specimen.text !== specimen.pristineText}
        wrap={wrap}
        onToggleWrap={() => setWrap((w) => !w)}
        onFormat={() => session.formatJson()}
        onReset={() => session.resetToPreset()}
      />
      <CodeWell
        id="specimen-editor"
        value={specimen.text}
        onChange={(t) => session.editText(t)}
        wrap={wrap}
        errorLine={errorLine}
        describedBy="specimen-syntax"
      />
      <HiddenUnicodeBar hidden={hidden} />
      {run.status === 'error' && (
        <div role="alert" className="flex items-start gap-2 border-t border-block-line bg-block-tint px-5 py-2 text-[12.5px] text-block">
          <span className="font-semibold">Inspection failed.</span>
          <span className="min-w-0 font-mono text-[12px] break-words">{run.message}</span>
        </div>
      )}
    </section>
  );
}
