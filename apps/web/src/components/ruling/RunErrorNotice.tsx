import type { InspectionSession } from '../../domain/InspectionSession';
import { useStore } from '../../hooks/useStore';
import { OutlineButton } from '../ui/Button';

/**
 * Makes a failed inspection obvious in the Ruling pane, so an earlier ruling is never mistaken
 * for the result of the request that just failed. (The Specimen pane carries the live alert.)
 */
export function RunErrorNotice({ session, hasRuling }: { session: InspectionSession; hasRuling: boolean }) {
  const { run } = useStore(session);
  if (run.status !== 'error') return null;

  return (
    <div role="status" className="flex flex-col gap-2 rounded-sm border border-block-line bg-block-tint px-3 py-2.5 text-[12.5px] text-block">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <p className="font-semibold">Inspection failed — no new ruling.</p>
          <p className="mt-0.5 font-mono text-[12px] break-words">{run.message}</p>
        </div>
        <OutlineButton onClick={() => void session.inspect()}>Retry</OutlineButton>
      </div>
      {hasRuling && <p className="text-ink/80">The ruling below is from an earlier inspection.</p>}
    </div>
  );
}
