import { useCallback, useEffect, useState } from 'react';
import { CliDrawer } from './components/CliDrawer';
import { RulingPane } from './components/RulingPane';
import { SpecimenIndex } from './components/SpecimenIndex';
import { SpecimenPane } from './components/SpecimenPane';
import { TopRail } from './components/TopRail';
import { WireLog } from './components/WireLog';
import { AuditStreamController } from './domain/AuditStreamController';
import { HealthMonitor } from './domain/HealthMonitor';
import { InspectionSession } from './domain/InspectionSession';

/**
 * OOUX layout. Objects: Specimen (centre), Ruling (right), Wire events (left, below
 * the specimen index). On desktop the grid fills the viewport and each pane scrolls
 * on its own; on mobile panes stack as Specimens → Specimen → Ruling → Wire Log.
 */
export function App() {
  const [health] = useState(() => new HealthMonitor());
  const [audit] = useState(() => new AuditStreamController());
  const [session] = useState(
    () =>
      new InspectionSession({
        initialPresetId: 'unicode-tag-smuggling',
        onRuling: () => {
          void health.refresh();
          // The SSE stream may still be connecting on first load; reconcile the Wire Log.
          void audit.hydrate();
        },
      }),
  );
  const [cliOpen, setCliOpen] = useState(false);

  useEffect(() => {
    health.start();
    audit.start();
    session.bootstrap();
    return () => {
      health.stop();
      audit.stop();
    };
  }, [health, audit, session]);

  const closeCli = useCallback(() => setCliOpen(false), []);
  const toggleCli = useCallback(() => setCliOpen((o) => !o), []);

  return (
    <div className="flex min-h-screen flex-col lg:h-screen lg:overflow-hidden">
      <TopRail health={health} audit={audit} cliOpen={cliOpen} onToggleCli={toggleCli} />

      <main className="grid flex-1 grid-cols-1 gap-px bg-line lg:min-h-0 lg:grid-cols-[272px_minmax(0,1fr)_minmax(400px,0.85fr)] lg:grid-rows-[auto_minmax(0,1fr)]">
        <SpecimenIndex session={session} className="lg:col-start-1 lg:row-start-1" />
        <SpecimenPane session={session} className="lg:col-start-2 lg:row-span-2 lg:row-start-1" />
        <RulingPane session={session} className="lg:col-start-3 lg:row-span-2 lg:row-start-1" />
        <WireLog audit={audit} session={session} className="max-h-[60vh] lg:col-start-1 lg:row-start-2 lg:max-h-none" />
      </main>

      {cliOpen && <CliDrawer onClose={closeCli} />}
    </div>
  );
}
