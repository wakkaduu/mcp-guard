import {
  ApiHttpError,
  clearAuditLog,
  fetchAuditLog,
  type AuditEvent,
  type AuditStats,
  type StreamConnectionState,
} from '../lib/api';
import { Store, errorMessage, isAbortError } from './Store';

export type WireConnection = 'idle' | StreamConnectionState;

export type ClearState =
  | { readonly status: 'idle' }
  | { readonly status: 'clearing' }
  | { readonly status: 'needs-token'; readonly message: string }
  | { readonly status: 'error'; readonly message: string }
  | { readonly status: 'cleared' };

export interface AuditStreamSnapshot {
  readonly connection: WireConnection;
  readonly stats: AuditStats;
  /** Newest first, bounded to `maxEvents`. */
  readonly events: readonly AuditEvent[];
  readonly clear: ClearState;
}

export interface AuditStreamOptions {
  streamUrl?: string;
  maxEvents?: number;
}

const EMPTY_STATS: AuditStats = {
  total: 0,
  allowed: 0,
  warned: 0,
  blocked: 0,
  avgDurationMs: 0,
  bufferSize: 0,
  maxEntries: 500,
};

const POLL_CONNECTED_MS = 20_000;
const POLL_DEGRADED_MS = 4_000;
const RETRY_BASE_MS = 1_500;
const RETRY_MAX_MS = 15_000;

/**
 * Owns the `EventSource('/api/audit/stream')` connection: reconnect backoff,
 * `/api/audit` hydration and reconciliation polling, running stats, a bounded
 * event list, and the (optionally token-protected) clear action.
 */
export class AuditStreamController extends Store<AuditStreamSnapshot> {
  readonly #streamUrl: string;
  readonly #maxEvents: number;
  #running = false;
  #source: EventSource | null = null;
  #retryTimer: ReturnType<typeof setTimeout> | null = null;
  #retryAttempt = 0;
  #pollTimer: ReturnType<typeof setInterval> | null = null;
  #hydrateAbort: AbortController | null = null;
  #seen = new Set<string>();

  constructor(options: AuditStreamOptions = {}) {
    super({ connection: 'idle', stats: EMPTY_STATS, events: [], clear: { status: 'idle' } });
    this.#streamUrl = options.streamUrl ?? '/api/audit/stream';
    this.#maxEvents = options.maxEvents ?? 200;
  }

  /** Idempotent: safe under React StrictMode double-mount. */
  start(): void {
    if (this.#running) return;
    this.#running = true;
    void this.hydrate();
    this.#connect(false);
    this.#schedulePoll();
  }

  stop(): void {
    this.#running = false;
    this.#closeSource();
    if (this.#retryTimer !== null) {
      clearTimeout(this.#retryTimer);
      this.#retryTimer = null;
    }
    if (this.#pollTimer !== null) {
      clearInterval(this.#pollTimer);
      this.#pollTimer = null;
    }
    this.#hydrateAbort?.abort();
    this.#hydrateAbort = null;
    this.setState({ connection: 'idle' });
  }

  /** Replaces the event list and stats with the server's ring buffer. */
  async hydrate(): Promise<void> {
    this.#hydrateAbort?.abort();
    const controller = new AbortController();
    this.#hydrateAbort = controller;
    try {
      const snapshot = await fetchAuditLog(this.#maxEvents, controller.signal);
      if (controller.signal.aborted) return;
      const events = snapshot.entries.slice(0, this.#maxEvents);
      this.#seen = new Set(events.map((e) => e.id));
      this.setState({ stats: snapshot.stats, events });
    } catch {
      // Transient failure: connection state and the poll loop cover recovery.
    } finally {
      if (this.#hydrateAbort === controller) this.#hydrateAbort = null;
    }
  }

  async clear(adminToken?: string): Promise<void> {
    if (this.state.clear.status === 'clearing') return;
    this.setState({ clear: { status: 'clearing' } });
    try {
      const res = await clearAuditLog(adminToken);
      this.#seen.clear();
      this.setState({ events: [], stats: res.stats, clear: { status: 'cleared' } });
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 401) {
        this.setState({
          clear: {
            status: 'needs-token',
            message: adminToken?.trim()
              ? 'Token rejected. Check ADMIN_TOKEN and try again.'
              : 'Clearing is protected by ADMIN_TOKEN.',
          },
        });
      } else if (!isAbortError(err)) {
        this.setState({
          clear: { status: 'error', message: errorMessage(err, 'Could not clear the audit log.') },
        });
      }
    }
  }

  dismissClearFeedback(): void {
    this.setState({ clear: { status: 'idle' } });
  }

  #connect(isReconnect: boolean): void {
    if (!this.#running || typeof EventSource === 'undefined') return;
    this.#setConnection(isReconnect ? 'reconnecting' : 'connecting');

    const source = new EventSource(this.#streamUrl);
    this.#source = source;

    source.onopen = () => {
      if (this.#source !== source) return;
      this.#retryAttempt = 0;
      this.#setConnection('connected');
      if (isReconnect) void this.hydrate();
    };

    source.addEventListener('stats', (evt: MessageEvent<string>) => {
      if (this.#source !== source) return;
      const stats = safeParse<AuditStats>(evt.data);
      if (!stats) return;
      if (stats.total === 0 && stats.bufferSize === 0) {
        this.#seen.clear();
        this.setState({ stats, events: [] });
      } else {
        this.setState({ stats });
      }
    });

    source.addEventListener('audit', (evt: MessageEvent<string>) => {
      if (this.#source !== source) return;
      const event = safeParse<AuditEvent>(evt.data);
      if (event) this.#ingest(event);
    });

    source.onerror = () => {
      if (this.#source !== source) return;
      this.#setConnection('reconnecting');
      // The browser retries on its own unless the source is CLOSED (e.g. HTTP 503 subscriber cap).
      if (source.readyState === EventSource.CLOSED) {
        this.#closeSource();
        const delay = Math.min(RETRY_MAX_MS, RETRY_BASE_MS * 1.6 ** this.#retryAttempt);
        this.#retryAttempt = Math.min(this.#retryAttempt + 1, 6);
        this.#retryTimer = setTimeout(() => {
          this.#retryTimer = null;
          this.#connect(true);
        }, delay);
      }
    };
  }

  #closeSource(): void {
    if (this.#source) {
      this.#source.close();
      this.#source = null;
    }
  }

  #setConnection(connection: WireConnection): void {
    if (this.state.connection === connection) return;
    this.setState({ connection });
    if (this.#running) this.#schedulePoll();
  }

  #schedulePoll(): void {
    if (this.#pollTimer !== null) clearInterval(this.#pollTimer);
    const interval = this.state.connection === 'connected' ? POLL_CONNECTED_MS : POLL_DEGRADED_MS;
    this.#pollTimer = setInterval(() => void this.hydrate(), interval);
  }

  #ingest(event: AuditEvent): void {
    if (this.#seen.has(event.id)) return;
    this.setState((prev) => {
      const events = [event, ...prev.events].slice(0, this.#maxEvents);
      // Rebuild from the bounded list so the dedupe set never outgrows it.
      this.#seen = new Set(events.map((e) => e.id));
      return { ...prev, events, stats: AuditStreamController.#accumulate(prev.stats, event) };
    });
  }

  static #accumulate(prev: AuditStats, event: AuditEvent): AuditStats {
    const total = prev.total + 1;
    const blocked = event.blocked || event.verdict === 'BLOCK';
    const warned = !blocked && event.verdict === 'WARN';
    return {
      total,
      allowed: prev.allowed + (!blocked && !warned ? 1 : 0),
      warned: prev.warned + (warned ? 1 : 0),
      blocked: prev.blocked + (blocked ? 1 : 0),
      avgDurationMs:
        Math.round(((prev.avgDurationMs * prev.total + event.durationMs) / total) * 1000) / 1000,
      bufferSize: Math.min(prev.maxEntries, prev.bufferSize + 1),
      maxEntries: prev.maxEntries,
    };
  }
}

function safeParse<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}
