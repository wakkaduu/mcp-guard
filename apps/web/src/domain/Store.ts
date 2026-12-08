export type StoreListener = () => void;

/**
 * Minimal observable state container compatible with React's `useSyncExternalStore`.
 * `subscribe` and `getSnapshot` are bound arrow properties so they can be passed
 * around detached. Snapshots are replaced, never mutated, so identity comparison
 * is enough for consumers to detect change.
 */
export abstract class Store<S extends object> {
  #state: S;
  readonly #listeners = new Set<StoreListener>();

  protected constructor(initial: S) {
    this.#state = initial;
  }

  readonly subscribe = (listener: StoreListener): (() => void) => {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  };

  readonly getSnapshot = (): S => this.#state;

  protected get state(): S {
    return this.#state;
  }

  protected setState(patch: Partial<S> | ((prev: S) => S)): void {
    const next = typeof patch === 'function' ? patch(this.#state) : { ...this.#state, ...patch };
    if (Object.is(next, this.#state)) {
      return;
    }
    this.#state = next;
    for (const listener of Array.from(this.#listeners)) {
      listener();
    }
  }
}

export function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message.length > 0 ? err.message : fallback;
}

export function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'AbortError') ||
    (err instanceof Error && err.name === 'AbortError')
  );
}
