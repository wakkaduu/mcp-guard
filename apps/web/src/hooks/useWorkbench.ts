import { useEffect, useState } from 'react';
import { AuditStreamController } from '../domain/AuditStreamController';
import { HealthMonitor } from '../domain/HealthMonitor';
import { InspectionSession } from '../domain/InspectionSession';
import { WorkbenchLayout } from '../domain/WorkbenchLayout';

export interface Workbench {
  readonly health: HealthMonitor;
  readonly audit: AuditStreamController;
  readonly session: InspectionSession;
  readonly layout: WorkbenchLayout;
}

/**
 * Composition root: builds the domain controllers once, wires their
 * collaboration, and owns their lifecycle. Components only receive instances.
 */
export function useWorkbench(): Workbench {
  const [workbench] = useState<Workbench>(() => {
    const health = new HealthMonitor();
    const audit = new AuditStreamController();
    const layout = new WorkbenchLayout();
    const session = new InspectionSession({
      initialPresetId: 'unicode-tag-smuggling',
      onRuling: () => {
        void health.refresh();
        // The SSE stream may still be connecting on first load; reconcile the Wire Log.
        void audit.hydrate();
      },
    });
    return { health, audit, session, layout };
  });

  useEffect(() => {
    const { health, audit, session } = workbench;
    health.start();
    audit.start();
    session.bootstrap();
    return () => {
      health.stop();
      audit.stop();
    };
  }, [workbench]);

  return workbench;
}
