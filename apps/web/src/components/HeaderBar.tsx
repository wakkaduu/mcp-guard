import { useEffect, useState } from 'react';
import type { HealthResponse } from '../lib/api';

export type HealthConnectionState = 'loading' | 'online' | 'error';

export interface HeaderBarProps {
  health: HealthResponse | null;
  healthState: HealthConnectionState;
  onRefreshHealth?: () => void;
}

const MEMORY_BUDGET_MB = 512;

const WRAP_SNIPPETS = [
  {
    id: 'lock',
    label: '1. Pin Approved Server Tools (mcp-lock.json v1)',
    code: 'npx mcp-guard lock ./tools-list.json --server filesystem --out ./mcp-lock.json',
  },
  {
    id: 'wrap',
    label: '2. Wrap Local stdio MCP Server in Enforce Mode',
    code: 'npx mcp-guard wrap --server filesystem --lock ./mcp-lock.json --mode enforce --audit-file ./mcp-audit.jsonl -- npx -y @modelcontextprotocol/server-filesystem /workspace',
  },
  {
    id: 'mcp-json',
    label: '3. Drop-In Claude Desktop / Cursor mcp.json Config',
    code: JSON.stringify(
      {
        mcpServers: {
          filesystem: {
            command: 'npx',
            args: [
              'mcp-guard',
              'wrap',
              '--server',
              'filesystem',
              '--lock',
              './mcp-lock.json',
              '--mode',
              'enforce',
              '--',
              'npx',
              '-y',
              '@modelcontextprotocol/server-filesystem',
              '/workspace',
            ],
          },
        },
      },
      null,
      2,
    ),
  },
] as const;

export function formatUptime(uptimeSec: number): string {
  const total = Math.max(0, Math.floor(uptimeSec));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${seconds}s`;
  }
  return `${seconds}s`;
}

export function HeaderBar({ health, healthState, onRefreshHealth }: HeaderBarProps) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!drawerOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setDrawerOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [drawerOpen]);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((current) => (current === id ? null : current));
      }, 1800);
    } catch {
      // Clipboard API unavailable in non-secure context
    }
  };

  const semanticStatus = health?.semanticProviders;
  const activeProviders = semanticStatus?.activeProviders ?? [];
  const semanticLabel =
    activeProviders.length > 0
      ? activeProviders.map((p) => (p === 'groq' ? 'Groq' : 'Workers AI')).join(' + ')
      : 'L1-Only Fallback';

  const rssPct = health
    ? Math.min(100, Math.round((health.memoryRssMb / MEMORY_BUDGET_MB) * 100))
    : 0;

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          {/* Brand identity */}
          <div className="flex items-center gap-3">
            <div
              className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-emerald-400 shadow-[0_0_18px_rgba(16,185,129,0.12)]"
              aria-hidden="true"
            >
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="h-5 w-5"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M12 3l7 3v5c0 5-3.5 9.5-7 10.5C8.5 20.5 5 16 5 11V6l7-3z"
                />
                <path strokeLinecap="round" strokeLinejoin="round" d="M9.5 12l2 2 3.5-3.5" />
              </svg>
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-base font-semibold tracking-tight text-slate-50 sm:text-lg">
                  MCP-Guard
                </h1>
                <span className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                  v{health?.version ?? '0.1.0'}
                </span>
                <span className="hidden rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-emerald-300 sm:inline-block">
                  SecOps Console
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Zero-Trust MCP Proxy, SHA-256 Tool Lockfile &amp; Real-Time Telemetry
              </p>
            </div>
          </div>

          {/* Right telemetry & CLI wrap button */}
          <div className="flex flex-wrap items-center gap-2.5">
            {/* Live /health status pill */}
            <div
              className="flex flex-wrap items-center gap-2.5 rounded-lg border border-slate-800 bg-slate-900/90 px-3 py-1.5 text-xs"
              aria-live="polite"
            >
              <button
                type="button"
                onClick={onRefreshHealth}
                title="Refresh /health telemetry"
                className="flex items-center gap-2 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 rounded"
              >
                <span
                  className={`h-2 w-2 shrink-0 rounded-full ${
                    healthState === 'online'
                      ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]'
                      : healthState === 'loading'
                        ? 'bg-amber-400 animate-pulse'
                        : 'bg-rose-500'
                  }`}
                  aria-hidden="true"
                />
                <span className="font-medium text-slate-200">
                  {healthState === 'online'
                    ? 'Online'
                    : healthState === 'loading'
                      ? 'Checking…'
                      : 'Offline'}
                </span>
              </button>

              {health && (
                <>
                  <span className="text-slate-700" aria-hidden="true">
                    |
                  </span>
                  <span className="font-mono tabular-nums text-slate-300" title="Process uptime">
                    up {formatUptime(health.uptimeSec)}
                  </span>
                  <span className="text-slate-700" aria-hidden="true">
                    |
                  </span>
                  <span
                    className="font-mono tabular-nums text-slate-300"
                    title={`Resident memory vs ${MEMORY_BUDGET_MB} MB single-container budget`}
                  >
                    RSS {health.memoryRssMb.toFixed(1)} MB{' '}
                    <span className="text-slate-500">({rssPct}%)</span>
                  </span>
                </>
              )}

              <span className="text-slate-700" aria-hidden="true">
                |
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px] ${
                  semanticStatus?.enabled
                    ? 'border border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                    : 'border border-slate-700 bg-slate-800/80 text-slate-400'
                }`}
                title={
                  semanticStatus
                    ? `Layer 2 Cache: ${semanticStatus.cache.size}/${semanticStatus.cache.maxEntries} entries (${semanticStatus.cache.hits} hits)`
                    : 'Layer 2 semantic triage provider status'
                }
              >
                <span>L2:</span>
                <span className="font-semibold">{semanticLabel}</span>
              </span>
            </div>

            {/* Quick-copy CLI mcp-guard wrap modal/drawer toggle */}
            <button
              type="button"
              onClick={() => setDrawerOpen((prev) => !prev)}
              aria-expanded={drawerOpen}
              aria-controls="cli-wrap-modal"
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-mono text-xs font-medium text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/20 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className="h-3.5 w-3.5"
                aria-hidden="true"
              >
                <path strokeLinecap="round" strokeLinejoin="round" d="M8 9l3 3-3 3m5 0h3" />
                <rect x="3" y="4" width="18" height="16" rx="2" />
              </svg>
              <span>mcp-guard wrap</span>
            </button>
          </div>
        </div>
      </header>

      {/* Quick-copy CLI Drawer / Modal */}
      {drawerOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/80 p-4 pt-16 backdrop-blur-xs"
          onClick={() => setDrawerOpen(false)}
        >
          <div
            id="cli-wrap-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="cli-wrap-modal-title"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl rounded-xl border border-slate-700/90 bg-slate-900 p-5 shadow-2xl"
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-3">
              <div>
                <h2
                  id="cli-wrap-modal-title"
                  className="text-base font-semibold text-slate-100"
                >
                  Protect Local MCP Servers with <code className="font-mono text-emerald-300">mcp-guard wrap</code>
                </h2>
                <p className="mt-0.5 text-xs text-slate-400">
                  Drop-in stdio JSON-RPC firewall for Claude Desktop, Cursor, Windsurf, and custom MCP hosts.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close CLI quickstart modal"
                className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-300 hover:bg-slate-700 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                Esc
              </button>
            </div>

            <div className="mt-4 space-y-3.5 max-h-[70vh] overflow-y-auto pr-1">
              {WRAP_SNIPPETS.map((snippet) => {
                const isCopied = copiedId === snippet.id;
                return (
                  <div
                    key={snippet.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/90 p-3"
                  >
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-300">{snippet.label}</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy(snippet.id, snippet.code)}
                        className="rounded border border-slate-700 bg-slate-800/90 px-2 py-0.5 font-mono text-[11px] text-slate-200 transition-colors hover:border-emerald-500/50 hover:text-emerald-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                      >
                        {isCopied ? 'Copied!' : 'Copy'}
                      </button>
                    </div>
                    <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-emerald-200/95">
                      {snippet.code}
                    </pre>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
