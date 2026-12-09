import type { InspectionSession, Specimen } from '../../domain/InspectionSession';
import { useInspectShortcutLabel } from '../../hooks/useInspectShortcuts';
import type { EngineMode } from '../../lib/api';
import { Kbd } from '../ui/Button';
import { Segmented } from '../ui/Segmented';

const MODE_OPTIONS = [
  { value: 'enforce', label: 'Enforce', title: 'Block payloads that fail inspection' },
  { value: 'audit', label: 'Audit', title: 'Record the verdict and let the payload through' },
] as const satisfies readonly { value: EngineMode; label: string; title: string }[];

/** Run options and the single primary action. */
export function SpecimenToolbar({
  session,
  specimen,
  running,
}: {
  session: InspectionSession;
  specimen: Specimen;
  running: boolean;
}) {
  const shortcut = useInspectShortcutLabel();
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-5 py-2.5">
      <Segmented<EngineMode> label="Engine mode" value={specimen.mode} onChange={(m) => session.setMode(m)} options={MODE_OPTIONS} />

      <label className="inline-flex cursor-pointer items-center gap-2 text-[12.5px] select-none" title="Run the Layer 2 semantic classifier when configured">
        <input
          type="checkbox"
          checked={specimen.enableSemantic}
          onChange={(e) => session.setEnableSemantic(e.target.checked)}
          className="h-4 w-4 accent-ink"
        />
        Semantic (L2)
      </label>

      <div className="ml-auto flex items-center gap-2">
        {running && (
          <button
            type="button"
            onClick={() => session.cancel()}
            className="inline-flex h-8 items-center gap-1.5 rounded-sm px-2.5 text-[12.5px] font-medium text-muted hover:bg-track hover:text-ink"
          >
            Cancel <Kbd>Esc</Kbd>
          </button>
        )}
        <button
          type="button"
          onClick={() => void session.inspect()}
          disabled={running}
          aria-keyshortcuts="Meta+Enter Control+Enter"
          className="inline-flex h-9 items-center gap-3 rounded-sm bg-rail pr-2 pl-4 text-[13px] font-semibold text-rail-text transition-transform duration-150 hover:-translate-y-px hover:bg-ink-hover active:translate-y-0 disabled:cursor-progress disabled:opacity-70 disabled:hover:translate-y-0"
        >
          {running ? 'Inspecting…' : 'Inspect'}
          <Kbd tone="dark">{shortcut}</Kbd>
        </button>
      </div>
    </div>
  );
}
