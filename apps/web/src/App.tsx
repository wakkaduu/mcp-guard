import { useCallback, useState } from 'react';
import { RulingPane } from './components/ruling/RulingPane';
import { CliDrawer } from './components/shell/CliDrawer';
import { TopRail } from './components/shell/TopRail';
import { WorkbenchGrid } from './components/shell/WorkbenchGrid';
import { SpecimenIndex } from './components/specimen/SpecimenIndex';
import { SpecimenPane } from './components/specimen/SpecimenPane';
import { WireLog } from './components/wire/WireLog';
import { useWorkbench } from './hooks/useWorkbench';

/** Page composition only. State lives in `src/domain`, view logic in `src/presenters`. */
export function App() {
  const { health, audit, session, layout } = useWorkbench();
  const [cliOpen, setCliOpen] = useState(false);
  const closeCli = useCallback(() => setCliOpen(false), []);
  const toggleCli = useCallback(() => setCliOpen((o) => !o), []);

  return (
    <div className="flex min-h-screen flex-col lg:h-screen lg:overflow-hidden">
      <a
        href="#specimen-editor"
        className="sr-only z-50 rounded-sm bg-ink px-3 py-2 text-[13px] font-semibold text-pane focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to specimen editor
      </a>
      <TopRail health={health} audit={audit} cliOpen={cliOpen} onToggleCli={toggleCli} />
      <WorkbenchGrid
        layout={layout}
        leftTop={(c) => <SpecimenIndex session={session} layout={layout} className={c} />}
        center={(c) => <SpecimenPane session={session} className={c} />}
        right={(c) => <RulingPane session={session} layout={layout} className={c} />}
        leftBottom={(c) => <WireLog audit={audit} session={session} className={c} />}
      />
      {cliOpen && <CliDrawer onClose={closeCli} />}
    </div>
  );
}
