import { fetchHealth, type HealthResponse } from '../lib/api';
import { Store, errorMessage } from './Store';

export type HealthStatus = 'checking' | 'online' | 'offline';

export interface HealthSnapshot {
  readonly status: HealthStatus;
  /** Last successful `/health` body. Kept (stale) while offline so the UI can still show it. */
  readonly health: HealthResponse | null;
  readonly error: string | null;
  readonly checkedAt: number | null;
}

export interface HealthMonitorOptions {
  intervalMs?: number;
  fetcher?: (signal: AbortSignal) => Promise<HealthResponse>;
}

/** Polls `GET /health` for uptime, resident memory and Layer 2 provider status. */
export class HealthMonitor extends Store<HealthSnapshot> {
  readonly #intervalMs: number;
  readonly #fetcher: (signal: AbortSignal) => Promise<HealthResponse>;
  #timer: ReturnType<typeof setInterval> | null = null;
  #inflight: AbortController | null = null;

  constructor(options: HealthMonitorOptions = {}) {
    super({ status: 'checking', health: null, error: null, checkedAt: null });
    this.#intervalMs = options.intervalMs ?? 15_000;
    this.#fetcher = options.fetcher ?? ((signal) => fetchHealth(signal));
  }

  /** Idempotent: safe under React StrictMode double-mount. */
  start(): void {
    if (this.#timer !== null) return;
    void this.refresh();
    this.#timer = setInterval(() => void this.refresh(), this.#intervalMs);
  }

  stop(): void {
    if (this.#timer !== null) {
      clearInterval(this.#timer);
      this.#timer = null;
    }
    this.#inflight?.abort();
    this.#inflight = null;
  }

  async refresh(): Promise<void> {
    this.#inflight?.abort();
    const controller = new AbortController();
    this.#inflight = controller;
    try {
      const health = await this.#fetcher(controller.signal);
      if (controller.signal.aborted) return;
      this.setState({ status: 'online', health, error: null, checkedAt: Date.now() });
    } catch (err) {
      if (controller.signal.aborted) return;
      this.setState({
        status: 'offline',
        error: errorMessage(err, 'Health check failed'),
        checkedAt: Date.now(),
      });
    } finally {
      if (this.#inflight === controller) this.#inflight = null;
    }
  }

  /** Human label for the active Layer 2 providers, e.g. `GROQ + WORKERS AI` or `L1-ONLY`. */
  static layer2Label(health: HealthResponse | null): string {
    const providers = health?.semanticProviders.activeProviders ?? [];
    if (providers.length === 0) return 'L1-ONLY';
    return providers.map((p) => (p === 'groq' ? 'GROQ' : 'WORKERS AI')).join(' + ');
  }
}
