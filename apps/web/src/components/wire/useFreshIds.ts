import { useEffect, useRef } from 'react';

const FRESH_MS = 1600;

/**
 * Reports ids that appeared after the first non-empty list, for ~1.6s, so new
 * rows can be highlighted without flashing hydrated history.
 */
export function useFreshIds(ids: readonly string[]): (id: string) => boolean {
  const firstSeen = useRef<Map<string, number> | null>(null);
  const now = Date.now();

  useEffect(() => {
    const t = Date.now();
    if (firstSeen.current === null) {
      if (ids.length === 0) return;
      firstSeen.current = new Map(ids.map((id) => [id, 0]));
      return;
    }
    const next = new Map<string, number>();
    for (const id of ids) next.set(id, firstSeen.current.get(id) ?? t);
    firstSeen.current = next;
  }, [ids]);

  return (id) => {
    const map = firstSeen.current;
    if (map === null) return false;
    const seen = map.get(id);
    return seen === undefined || (seen > 0 && now - seen < FRESH_MS);
  };
}
