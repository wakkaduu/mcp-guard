import { useEffect, useState } from 'react';
import type { AuditStreamController } from '../domain/AuditStreamController';
import type { InspectionSession } from '../domain/InspectionSession';
import { useStore } from '../hooks/useStore';
import { formatClock, formatMs } from '../lib/format';
import { SectionHeader, VerdictTag } from './SectionHeader';

export function WireLog({
  audit,
  session,
  className = '',
}: {
  audit: AuditStreamController;
  session: InspectionSession;
  className?: string;
}) {
  const { events, stats, clear, connection } = useStore(audit);
  const { selectedWireEventId } = useStore(session);
  const [confirming, setConfirming] = useState(false);
  const [token, setToken] = useState('');

  useEffect(() => {
    if (!confirming) return;
    const t = window.setTimeout(() => setConfirming(false), 4000);
    return () => window.clearTimeout(t);
  }, [confirming]);

  useEffect(() => {
    if (clear.status !== 'cleared') return;
    setToken('');
    const t = window.setTimeout(() => audit.dismissClearFeedback(), 2500);
    return () => window.clearTimeout(t);
  }, [clear.status, audit]);

  const onClearClick = () => {
    if (!confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);
    void audit.clear(token || undefined);
  };

  return (
    <section aria-labelledby="wire-heading" className={`flex min-h-0 flex-col bg-canvas ${className}`}>
      <SectionHeader
        id="wire-heading"
        title="Wire Log"
        meta={`${stats.bufferSize}/${stats.maxEntries}`}
      >
        {connection === 'reconnecting' && (
          <span className="font-mono text-[10px] text-warn">polling</span>
        )}
        <button
          type="button"
          onClick={onClearClick}
          disabled={clear.status === 'clearing' || (events.length === 0 && !confirming)}
          className={`rounded-xs px-1 font-mono text-[10.5px] disabled:opacity-40 ${
            confirming ? 'bg-block text-pane' : 'text-muted hover:text-ink hover:underline'
          }`}
        >
          {clear.status === 'clearing' ? 'Clearing…' : confirming ? 'Confirm clear' : 'Clear'}
        </button>
      </SectionHeader>

      {clear.status === 'needs-token' && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void audit.clear(token);
          }}
          className="flex flex-col gap-1.5 border-b border-line bg-warn-tint px-3 py-2"
        >
          <p className="text-[11.5px]" role="status">
            {clear.message}
          </p>
          <div className="flex gap-1.5">
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="ADMIN_TOKEN"
              aria-label="Admin token"
              autoComplete="off"
              className="min-w-0 flex-1 rounded-xs border border-line bg-pane px-2 py-1 font-mono text-[11px] focus:border-ink focus:outline-none"
            />
            <button
              type="submit"
              disabled={token.trim().length === 0}
              className="rounded-xs bg-ink px-2 font-mono text-[11px] text-pane disabled:opacity-40"
            >
              Clear
            </button>
            <button
              type="button"
              onClick={() => audit.dismissClearFeedback()}
              className="px-1 font-mono text-[11px] text-muted hover:text-ink"
            >
              Cancel
            </button>
          </div>
        </form>
      )}
      {clear.status === 'error' && (
        <div role="alert" className="flex items-start gap-2 border-b border-line bg-block-tint px-3 py-2 text-[11.5px]">
          <span className="flex-1">{clear.message}</span>
          <button type="button" onClick={() => audit.dismissClearFeedback()} className="font-mono text-[11px] text-muted hover:text-ink">
            Dismiss
          </button>
        </div>
      )}
      {clear.status === 'cleared' && (
        <p role="status" className="border-b border-line px-3 py-1.5 text-[11.5px] text-muted">
          Audit buffer cleared.
        </p>
      )}

      {events.length === 0 ? (
        <p className="px-3 py-4 text-[12px] leading-relaxed text-muted">
          No traffic yet. Inspect a specimen, or route MCP traffic through{' '}
          <code className="font-mono text-ink">/api/proxy/mcp</code>.
        </p>
      ) : (
        <ol className="min-h-0 flex-1 overflow-y-auto" aria-label="Recorded events, newest first">
          {events.map((e) => {
            const selected = e.id === selectedWireEventId;
            return (
              <li key={e.id}>
                <button
                  type="button"
                  aria-current={selected ? 'true' : undefined}
                  onClick={() => session.selectWireEvent(e)}
                  className={`grid w-full grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-2 gap-y-0.5 border-b border-l-2 border-b-line py-1.5 pr-3 pl-[10px] text-left ${
                    selected ? 'border-l-ink bg-pane' : 'border-l-transparent hover:bg-pane/60'
                  }`}
                >
                  <VerdictTag verdict={e.verdict} />
                  <span className="truncate font-mono text-[11.5px] font-medium">{e.serverId}</span>
                  <time dateTime={e.timestamp} className="font-mono text-[10.5px] text-muted tabular-nums">
                    {formatClock(e.timestamp)}
                  </time>
                  <span className="col-span-2 truncate font-mono text-[10.5px] text-muted">
                    {e.method}
                    {e.toolName ? ` · ${e.toolName}` : ''}
                    {e.transport !== 'inspect' ? ` · ${e.transport}` : ''}
                  </span>
                  <span className="text-right font-mono text-[10.5px] text-muted tabular-nums">
                    {formatMs(e.durationMs)} ms
                  </span>
                </button>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}
