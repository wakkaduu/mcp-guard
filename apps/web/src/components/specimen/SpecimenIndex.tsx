import type { InspectionSession } from '../../domain/InspectionSession';
import type { WorkbenchLayout } from '../../domain/WorkbenchLayout';
import { useStore } from '../../hooks/useStore';
import { pad2 } from '../../lib/format';
import { presetName, threatTag } from '../../presenters/specimen';
import { VerdictPill } from '../ui/Badge';
import { IconButton } from '../ui/Button';
import { Chevron, PanelIcon } from '../ui/Icon';
import { VERDICT_FILL } from '../ui/tokens';

/** Preset list: number, name, expected verdict. Title and threat tag on hover. */
export function SpecimenIndex({
  session,
  layout,
  className = '',
}: {
  session: InspectionSession;
  layout: WorkbenchLayout;
  className?: string;
}) {
  const { specimen } = useStore(session);
  const { specimensCollapsed: listHidden } = useStore(layout);
  const presets = session.presets;
  const active = presets.find((p) => p.id === specimen.presetId);

  return (
    <nav aria-labelledby="specimens-heading" className={`flex flex-col bg-canvas ${className}`}>
      <div className="flex h-10 shrink-0 items-center border-b border-line bg-pane pr-1.5">
        <button
          type="button"
          aria-expanded={!listHidden}
          aria-controls="specimen-list"
          onClick={() => layout.toggleSpecimens()}
          className="flex h-full min-w-0 flex-1 items-center gap-2 px-3 text-left hover:bg-sunken"
        >
          <Chevron open={!listHidden} className="text-muted" />
          <h2 id="specimens-heading" className="text-[13px] font-semibold">
            Specimens
          </h2>
          {listHidden && active && <span className="truncate text-[12px] text-muted">{presetName(active)}</span>}
        </button>
        <span className="hidden lg:contents">
          <IconButton label="Collapse left panel" onClick={() => layout.togglePane('left')}>
            <PanelIcon side="left" collapsed={false} />
          </IconButton>
        </span>
      </div>

      {!listHidden && (
        <ol id="specimen-list" className="flex flex-col gap-px p-1.5">
          {presets.map((p) => {
            const isActive = p.id === specimen.presetId;
            const edited = isActive && specimen.text !== specimen.pristineText;
            return (
              <li key={p.id}>
                <button
                  type="button"
                  aria-current={isActive ? 'true' : undefined}
                  onClick={() => session.selectPreset(p.id)}
                  title={`${p.title}\n${threatTag(p)} · expected ${p.expectedVerdict}`}
                  className={`relative flex h-9 w-full items-center gap-2.5 rounded-sm border pr-2 pl-3 text-left ${
                    isActive ? 'border-line bg-pane' : 'border-transparent hover:bg-pane/70'
                  }`}
                >
                  {isActive && (
                    <span aria-hidden="true" className={`absolute -top-px -bottom-px -left-px w-[3px] rounded-l-sm ${VERDICT_FILL[p.expectedVerdict]}`} />
                  )}
                  <span className="w-5 shrink-0 font-mono text-[11px] text-muted tabular-nums">{pad2(p.index)}</span>
                  <span className={`min-w-0 flex-1 truncate text-[13px] ${isActive ? 'font-semibold' : ''}`}>
                    {presetName(p)}
                    {edited && (
                      <span className="ml-1.5 inline-block h-1.5 w-1.5 rounded-full bg-warn align-middle" aria-label="edited" title="Edited" />
                    )}
                  </span>
                  <VerdictPill verdict={p.expectedVerdict} size="xs" />
                </button>
              </li>
            );
          })}
        </ol>
      )}
    </nav>
  );
}
