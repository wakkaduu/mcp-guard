import { useEffect, useMemo } from 'react';
import type { InspectionSession } from '../domain/InspectionSession';

/** ⌘/Ctrl+Enter inspects from anywhere; Escape cancels an in-flight inspection. */
export function useInspectShortcuts(session: InspectionSession): void {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
        e.preventDefault();
        void session.inspect();
      } else if (e.key === 'Escape' && session.getSnapshot().run.status === 'running') {
        session.cancel();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [session]);
}

export function useInspectShortcutLabel(): string {
  return useMemo(() => {
    const platform = typeof navigator === 'undefined' ? '' : navigator.platform || navigator.userAgent;
    return /Mac|iPhone|iPad/i.test(platform) ? '⌘↵' : 'Ctrl ↵';
  }, []);
}
