import { useEffect, useState } from 'react';
import type { AuditStreamController } from '../../domain/AuditStreamController';
import { useStore } from '../../hooks/useStore';
import { GhostButton } from '../ui/Button';

/** Two-step clear (click, then confirm within 4s); asks for ADMIN_TOKEN on 401. */
export function ClearButton({ audit, disabled }: { audit: AuditStreamController; disabled: boolean }) {
  const { clear } = useStore(audit);
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    if (!confirming) return;
    const t = window.setTimeout(() => setConfirming(false), 4000);
    return () => window.clearTimeout(t);
  }, [confirming]);

  if (confirming) {
    return (
      <button
        type="button"
        onClick={() => {
          setConfirming(false);
          void audit.clear();
        }}
        className="inline-flex h-6 items-center rounded-xs bg-block px-2 text-[12px] font-semibold text-pane"
      >
        Confirm clear
      </button>
    );
  }
  return (
    <GhostButton onClick={() => setConfirming(true)} disabled={disabled || clear.status === 'clearing'}>
      {clear.status === 'clearing' ? 'Clearing…' : 'Clear'}
    </GhostButton>
  );
}

/** Feedback strip under the header: token prompt, error, or success. */
export function ClearFeedback({ audit }: { audit: AuditStreamController }) {
  const { clear } = useStore(audit);
  const [token, setToken] = useState('');

  useEffect(() => {
    if (clear.status !== 'cleared') return;
    setToken('');
    const t = window.setTimeout(() => audit.dismissClearFeedback(), 2500);
    return () => window.clearTimeout(t);
  }, [clear.status, audit]);

  if (clear.status === 'needs-token') {
    return (
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void audit.clear(token);
        }}
        className="flex flex-col gap-1.5 border-b border-warn-line bg-warn-tint px-3 py-2"
      >
        <p role="status" className="text-[12px]">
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
            className="h-7 min-w-0 flex-1 rounded-xs border border-line-strong bg-pane px-2 font-mono text-[12px] focus:border-ink focus:outline-none"
          />
          <button type="submit" disabled={token.trim().length === 0} className="h-7 rounded-xs bg-ink px-2.5 text-[12px] font-semibold text-pane disabled:opacity-40">
            Clear
          </button>
          <GhostButton className="h-7" onClick={() => audit.dismissClearFeedback()}>
            Cancel
          </GhostButton>
        </div>
      </form>
    );
  }
  if (clear.status === 'error') {
    return (
      <div role="alert" className="flex items-center gap-2 border-b border-block-line bg-block-tint px-3 py-1.5 text-[12px]">
        <span className="flex-1">{clear.message}</span>
        <GhostButton onClick={() => audit.dismissClearFeedback()}>Dismiss</GhostButton>
      </div>
    );
  }
  if (clear.status === 'cleared') {
    return (
      <p role="status" className="border-b border-line bg-pane px-3 py-1.5 text-[12px] text-muted">
        Audit buffer cleared.
      </p>
    );
  }
  return null;
}
