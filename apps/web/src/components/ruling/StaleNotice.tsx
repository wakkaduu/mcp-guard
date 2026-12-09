import { rulingFreshness, type InspectionSession } from '../../domain/InspectionSession';
import { useStore } from '../../hooks/useStore';
import { OutlineButton } from '../ui/Button';

const MESSAGE = {
  edited: 'Specimen changed since this ruling.',
  other: 'This ruling is for a different specimen.',
  wire: 'Showing a recorded Wire Log event.',
} as const;

/** Flags a ruling that no longer matches the editor, with a one-click refresh. */
export function StaleNotice({ session }: { session: InspectionSession }) {
  const snapshot = useStore(session);
  const freshness = rulingFreshness(snapshot);
  if (freshness === null || freshness === 'current') return null;

  return (
    <div
      role="status"
      title={freshness === 'other' ? (snapshot.ruling?.specimenTitle ?? undefined) : undefined}
      className={`flex items-center gap-3 rounded-sm border px-3 py-1.5 text-[12.5px] ${
        freshness === 'edited' ? 'border-warn-line bg-warn-tint' : 'border-line bg-pane'
      }`}
    >
      <span className="min-w-0 flex-1">{MESSAGE[freshness]}</span>
      <OutlineButton onClick={() => void session.inspect()} disabled={snapshot.run.status === 'running'}>
        Inspect specimen
      </OutlineButton>
    </div>
  );
}
