import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiHttpError,
  clearAuditLog,
  fetchAuditLog,
  subscribeAuditStream,
  type AuditEvent,
  type AuditStats,
  type StreamConnectionState,
  type Verdict,
} from '../lib/api';
import { FindingItemCard } from './PlaygroundPanel';

const MAX_UI_EVENTS = 200;

const EMPTY_STATS: AuditStats = {
  total: 0,
  allowed: 0,
  warned: 0,
  blocked: 0,
  avgDurationMs: 0,
  bufferSize: 0,
  maxEntries: 500,
};

function rowVerdictClasses(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    case 'WARN':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    case 'BLOCK':
      return 'border-rose-500/50 bg-rose-500/15 text-rose-300';
  }
}

function formatEventTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function incrementStatsWithEvent(prev: AuditStats, event: AuditEvent): AuditStats {
  const nextTotal = prev.total + 1;
  const isBlocked = event.blocked || event.verdict === 'BLOCK';
  const isWarned = !isBlocked && event.verdict === 'WARN';
  const isAllowed = !isBlocked && !isWarned;

  const avgDurationMs =
    Math.round(((prev.avgDurationMs * prev.total + event.durationMs) / nextTotal) * 1000) / 1000;

  return {
    total: nextTotal,
    allowed: prev.allowed + (isAllowed ? 1 : 0),
    warned: prev.warned + (isWarned ? 1 : 0),
    blocked: prev.blocked + (isBlocked ? 1 : 0),
    avgDurationMs,
    bufferSize: Math.min(prev.maxEntries, prev.bufferSize + 1),
    maxEntries: prev.maxEntries,
  };
}

export function LiveAuditFeed() {
  const [stats, setStats] = useState<AuditStats>(EMPTY_STATS);
  const [entries, setEntries] = useState<AuditEvent[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [streamState, setStreamState] = useState<StreamConnectionState>('connecting');

  const [isClearing, setIsClearing] = useState<boolean>(false);
  const [authPromptOpen, setAuthPromptOpen] = useState<boolean>(false);
  const [adminToken, setAdminToken] = useState<string>('');
  const [clearFeedback, setClearFeedback] = useState<{
    tone: 'info' | 'warn' | 'error';
    text: string;
  } | null>(null);

  const seenIdsRef = useRef<Set<string>>(new Set());

  const syncAuditSnapshot = useCallback(async (signal?: AbortSignal) => {
    try {
      const snapshot = await fetchAuditLog(MAX_UI_EVENTS, signal);
      setStats(snapshot.stats);
      const nextSeen = new Set<string>();
      for (const item of snapshot.entries) {
        nextSeen.add(item.id);
      }
      seenIdsRef.current = nextSeen;
      setEntries(snapshot.entries);
    } catch {
      // Transient fetch failure handled by stream state & retry poll
    }
  }, []);

  // Initial fetch + live EventSource subscription
  useEffect(() => {
    const abortController = new AbortController();
    void syncAuditSnapshot(abortController.signal);

    const unsubscribe = subscribeAuditStream({
      onStateChange: (nextState) => {
        setStreamState(nextState);
      },
      onStats: (incomingStats) => {
        setStats(incomingStats);
        if (incomingStats.total === 0 && incomingStats.bufferSize === 0) {
          seenIdsRef.current.clear();
          setEntries([]);
        }
      },
      onAudit: (incomingEvent) => {
        if (seenIdsRef.current.has(incomingEvent.id)) {
          return;
        }
        seenIdsRef.current.add(incomingEvent.id);
        setEntries((prev) => [incomingEvent, ...prev].slice(0, MAX_UI_EVENTS));
        setStats((prev) => incrementStatsWithEvent(prev, incomingEvent));
      },
    });

    return () => {
      abortController.abort();
      unsubscribe();
    };
  }, [syncAuditSnapshot]);

  // Fallback polling when SSE is reconnecting/connecting, plus periodic reconciliation
  useEffect(() => {
    const pollIntervalMs = streamState === 'connected' ? 20_000 : 4_000;
    const timer = window.setInterval(() => {
      void syncAuditSnapshot();
    }, pollIntervalMs);

    return () => window.clearInterval(timer);
  }, [streamState, syncAuditSnapshot]);

  const selectedEvent = useMemo(
    () => entries.find((item) => item.id === selectedEventId) ?? null,
    [entries, selectedEventId],
  );

  const handleClearLog = async (tokenOverride?: string) => {
    setIsClearing(true);
    setClearFeedback(null);
    try {
      const res = await clearAuditLog(tokenOverride ?? adminToken);
      seenIdsRef.current.clear();
      setEntries([]);
      setStats(res.stats);
      setSelectedEventId(null);
      setAuthPromptOpen(false);
      setClearFeedback({ tone: 'info', text: 'Audit ring buffer cleared.' });
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 401) {
        setAuthPromptOpen(true);
        setClearFeedback({
          tone: 'warn',
          text: 'Protected by ADMIN_TOKEN (HTTP 401). Provide Bearer token below to clear, or continue read-only monitoring.',
        });
      } else {
        setClearFeedback({
          tone: 'error',
          text: err instanceof Error ? err.message : 'Unable to clear audit log.',
        });
      }
    } finally {
      setIsClearing(false);
    }
  };

  return (
    <section
      aria-labelledby="audit-feed-heading"
      className="flex flex-col gap-4 rounded-xl border border-slate-800/90 bg-slate-900/60 p-4 shadow-lg sm:p-5"
    >
      {/* Header + SSE live status + Clear Log button */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-800/80 pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h2 id="audit-feed-heading" className="text-base font-semibold text-white sm:text-lg">
              Live Telemetry &amp; Audit Stream
            </h2>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] ${
                streamState === 'connected'
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
              }`}
              aria-live="polite"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  streamState === 'connected'
                    ? 'bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.9)]'
                    : 'bg-amber-400 animate-pulse'
                }`}
                aria-hidden="true"
              />
              <span>
                {streamState === 'connected'
                  ? 'SSE Live'
                  : streamState === 'connecting'
                    ? 'Connecting SSE…'
                    : 'Reconnecting · Fallback Poll'}
              </span>
            </span>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Real-time ring buffer ({stats.bufferSize}/{stats.maxEntries}) from{' '}
            <code className="font-mono text-slate-300">/api/audit/stream</code> across{' '}
            <code className="font-mono text-slate-300">inspect</code> and{' '}
            <code className="font-mono text-slate-300">http</code> proxy traffic.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleClearLog()}
          disabled={isClearing}
          className="rounded-lg border border-slate-700 bg-slate-800/90 px-2.5 py-1.5 font-mono text-xs text-slate-300 transition-colors hover:border-rose-500/50 hover:bg-rose-950/30 hover:text-rose-200 disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
        >
          {isClearing ? 'Clearing…' : 'Clear Log'}
        </button>
      </div>

      {/* Clear feedback / graceful 401 admin token bar */}
      {clearFeedback && (
        <div
          role="status"
          className={`rounded-lg border px-3 py-2 text-xs ${
            clearFeedback.tone === 'warn'
              ? 'border-amber-500/40 bg-amber-950/25 text-amber-200'
              : clearFeedback.tone === 'error'
                ? 'border-rose-500/45 bg-rose-950/30 text-rose-200'
                : 'border-emerald-500/35 bg-emerald-950/25 text-emerald-200'
          }`}
        >
          <div className="flex items-start justify-between gap-2">
            <span>{clearFeedback.text}</span>
            <button
              type="button"
              onClick={() => {
                setClearFeedback(null);
                setAuthPromptOpen(false);
              }}
              aria-label="Dismiss message"
              className="shrink-0 font-mono text-[11px] text-slate-400 hover:text-white"
            >
              ✕
            </button>
          </div>

          {authPromptOpen && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleClearLog(adminToken);
              }}
              className="mt-2 flex flex-wrap items-center gap-2"
            >
              <input
                type="password"
                value={adminToken}
                onChange={(e) => setAdminToken(e.target.value)}
                placeholder="Optional ADMIN_TOKEN"
                aria-label="Admin bearer token"
                className="flex-1 min-w-[160px] rounded border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-amber-400 focus:outline-none"
              />
              <button
                type="submit"
                disabled={isClearing || adminToken.trim().length === 0}
                className="rounded border border-amber-500/50 bg-amber-500/20 px-2.5 py-1 font-mono text-xs font-medium text-amber-200 hover:bg-amber-500/30 disabled:opacity-50"
              >
                Authorize &amp; Clear
              </button>
            </form>
          )}
        </div>
      )}

      {/* KPI Strip: Total, Allowed, Warned, Blocked, Avg ms */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        <div className="rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2">
          <span className="block font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Total
          </span>
          <span className="mt-0.5 block font-mono text-lg font-bold tabular-nums text-slate-100">
            {stats.total}
          </span>
        </div>
        <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 px-3 py-2">
          <span className="block font-mono text-[10px] uppercase tracking-wider text-emerald-400/90">
            Allowed
          </span>
          <span className="mt-0.5 block font-mono text-lg font-bold tabular-nums text-emerald-300">
            {stats.allowed}
          </span>
        </div>
        <div className="rounded-lg border border-amber-500/25 bg-amber-950/15 px-3 py-2">
          <span className="block font-mono text-[10px] uppercase tracking-wider text-amber-400/90">
            Warned
          </span>
          <span className="mt-0.5 block font-mono text-lg font-bold tabular-nums text-amber-300">
            {stats.warned}
          </span>
        </div>
        <div className="rounded-lg border border-rose-500/25 bg-rose-950/15 px-3 py-2">
          <span className="block font-mono text-[10px] uppercase tracking-wider text-rose-400/90">
            Blocked
          </span>
          <span className="mt-0.5 block font-mono text-lg font-bold tabular-nums text-rose-300">
            {stats.blocked}
          </span>
        </div>
        <div className="col-span-2 sm:col-span-1 rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-2">
          <span className="block font-mono text-[10px] uppercase tracking-wider text-cyan-400/90">
            Avg ms
          </span>
          <span className="mt-0.5 block font-mono text-lg font-bold tabular-nums text-cyan-200">
            {stats.avgDurationMs.toFixed(1)}
          </span>
        </div>
      </div>

      {/* Real-time scrollable event log */}
      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between font-mono text-[11px] text-slate-400">
          <span>Recent Events (click row to inspect findings)</span>
          <span>{entries.length} buffered</span>
        </div>

        {entries.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 bg-slate-950/50 p-6 text-center text-xs text-slate-400">
            No audit events recorded yet. Run an inspection in the Playground or send MCP traffic
            through <code className="font-mono text-slate-300">/api/proxy/mcp</code> to stream live
            verdicts here.
          </div>
        ) : (
          <div className="max-h-[430px] space-y-1.5 overflow-y-auto pr-1">
            {entries.map((event) => {
              const isSelected = event.id === selectedEventId;
              return (
                <button
                  key={event.id}
                  type="button"
                  aria-expanded={isSelected}
                  onClick={() =>
                    setSelectedEventId((curr) => (curr === event.id ? null : event.id))
                  }
                  className={`w-full rounded-lg border p-2.5 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    isSelected
                      ? 'border-emerald-500/50 bg-slate-950 shadow-[0_0_15px_rgba(16,185,129,0.1)]'
                      : 'border-slate-800/90 bg-slate-950/70 hover:border-slate-700 hover:bg-slate-950'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold ${rowVerdictClasses(
                          event.verdict,
                        )}`}
                      >
                        {event.verdict}
                      </span>
                      <span className="font-mono text-xs font-semibold text-slate-100">
                        {event.serverId}
                      </span>
                      <span className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                        {event.method}
                      </span>
                      {event.toolName && (
                        <span className="font-mono text-[11px] text-emerald-300">
                          {event.toolName}
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] tabular-nums text-slate-400">
                      {formatEventTime(event.timestamp)}
                    </span>
                  </div>

                  <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-400">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="uppercase text-slate-500">{event.transport}</span>
                      <span aria-hidden="true">·</span>
                      <span>risk {event.riskScore}</span>
                      <span aria-hidden="true">·</span>
                      <span>
                        {event.findings.length}{' '}
                        {event.findings.length === 1 ? 'finding' : 'findings'}
                      </span>
                    </div>
                    <span className="tabular-nums text-slate-300">
                      {event.durationMs.toFixed(2)} ms
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Selected Event Forensic Drill-down */}
      {selectedEvent && (
        <div className="rounded-xl border border-emerald-500/35 bg-slate-950 p-3.5">
          <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-300">
                  Event Drill-Down
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  {selectedEvent.serverId} · {selectedEvent.method}
                  {selectedEvent.toolName ? ` (${selectedEvent.toolName})` : ''}
                </span>
              </div>
              <span className="block font-mono text-[10px] text-slate-500">
                id: {selectedEvent.id} · {selectedEvent.direction}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSelectedEventId(null)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:text-white"
            >
              Close
            </button>
          </div>

          {selectedEvent.findings.length === 0 ? (
            <p className="mt-3 text-xs text-emerald-300">
              Clean event — 0 security findings triggered.
            </p>
          ) : (
            <ul className="mt-3 max-h-[340px] space-y-2.5 overflow-y-auto pr-1">
              {selectedEvent.findings.map((finding, idx) => (
                <FindingItemCard
                  key={`${selectedEvent.id}-${finding.code}-${idx}`}
                  finding={finding}
                />
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
