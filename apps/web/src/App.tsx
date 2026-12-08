import { useEffect, useState, type KeyboardEvent } from 'react';

interface HealthPayload {
  status: 'ok';
  service: string;
  version: string;
  uptimeSec: number;
  memoryRssMb: number;
}

type TabId = 'playground' | 'scanner' | 'audit' | 'limits';

interface TabConfig {
  id: TabId;
  label: string;
  gate: string;
  headline: string;
  description: string;
}

const MEMORY_LIMIT_MB = 512;

const TABS: TabConfig[] = [
  {
    id: 'playground',
    label: 'Playground',
    gate: 'Gate 3',
    headline: 'Interactive MCP Attack Playground',
    description:
      'Run controlled simulations against embedded mock MCP servers covering tool poisoning (MCP-03), rug-pull mutations, invisible Unicode injection, and cross-server shadowing.',
  },
  {
    id: 'scanner',
    label: 'Live Scanner',
    gate: 'Gate 1–2',
    headline: 'Manifest & Lockfile Inspector',
    description:
      'Paste or upload an MCP tools/list payload and mcp-lock.json manifest to run deterministic Layer 1 SHA-256 verification and optional Layer 2 semantic classification.',
  },
  {
    id: 'audit',
    label: 'Audit Log',
    gate: 'Gate 2',
    headline: 'Proxy Decision & Findings Stream',
    description:
      'Inspect allowed and blocked tools/call invocations with exact finding codes, rule evidence, and latency telemetry.',
  },
  {
    id: 'limits',
    label: 'Honest Limits',
    gate: 'Gate 0',
    headline: 'Scope, Assumptions & Honest Limits',
    description:
      'Transparent engineering boundaries for MCP-Guard running on a single-container 512 MB RAM budget.',
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>('playground');
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [healthState, setHealthState] = useState<'loading' | 'online' | 'error'>('loading');

  useEffect(() => {
    let active = true;

    async function fetchHealth() {
      try {
        const res = await fetch('/health', { cache: 'no-store' });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = (await res.json()) as HealthPayload;
        if (active) {
          setHealth(data);
          setHealthState('online');
        }
      } catch {
        if (active) {
          setHealthState('error');
        }
      }
    }

    void fetchHealth();
    const interval = window.setInterval(() => {
      void fetchHealth();
    }, 15_000);

    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') {
      return;
    }
    event.preventDefault();
    const nextIndex =
      event.key === 'ArrowRight'
        ? (index + 1) % TABS.length
        : (index - 1 + TABS.length) % TABS.length;
    const nextTab = TABS[nextIndex];
    if (nextTab) {
      setActiveTab(nextTab.id);
    }
  };

  const currentTab = TABS.find((t) => t.id === activeTab) ?? TABS[0]!;
  const memoryPercent = health
    ? Math.min(100, Math.round((health.memoryRssMb / MEMORY_LIMIT_MB) * 100))
    : 0;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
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
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight text-white">MCP-Guard</h1>
                <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs font-mono text-slate-300">
                  v{health?.version ?? '0.1.0'}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Zero-Trust MCP Security Proxy &amp; SHA-256 Tool Lockfile
              </p>
            </div>
          </div>

          <div
            className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-900 px-3.5 py-2 text-xs"
            aria-live="polite"
          >
            <span
              className={`h-2.5 w-2.5 rounded-full ${
                healthState === 'online'
                  ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]'
                  : healthState === 'loading'
                    ? 'bg-amber-400 animate-pulse'
                    : 'bg-rose-500'
              }`}
              aria-hidden="true"
            />
            <div className="flex flex-col">
              <span className="font-medium text-slate-200">
                {healthState === 'online'
                  ? 'Proxy Online'
                  : healthState === 'loading'
                    ? 'Checking /health…'
                    : 'Health Unreachable'}
              </span>
              <span className="font-mono text-slate-400">
                {health
                  ? `RSS ${health.memoryRssMb.toFixed(1)} / ${MEMORY_LIMIT_MB} MB (${memoryPercent}%) · up ${Math.floor(health.uptimeSec)}s`
                  : `Budget: <200 / ${MEMORY_LIMIT_MB} MB RSS`}
              </span>
            </div>
          </div>
        </div>

        <nav className="mx-auto max-w-6xl px-4 sm:px-6" aria-label="Primary sections">
          <div role="tablist" className="flex gap-1 overflow-x-auto border-t border-slate-800/60 pt-2">
            {TABS.map((tab, idx) => {
              const selected = tab.id === activeTab;
              return (
                <button
                  key={tab.id}
                  role="tab"
                  id={`tab-${tab.id}`}
                  aria-selected={selected}
                  aria-controls={`panel-${tab.id}`}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  className={`whitespace-nowrap rounded-t-md px-4 py-2.5 text-sm font-medium transition-colors border-b-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    selected
                      ? 'border-emerald-400 bg-slate-950 text-emerald-300'
                      : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 sm:px-6 py-8">
        <section
          role="tabpanel"
          id={`panel-${currentTab.id}`}
          aria-labelledby={`tab-${currentTab.id}`}
          className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h2 className="text-xl font-semibold text-white">{currentTab.headline}</h2>
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-0.5 text-xs font-mono text-emerald-300">
              {currentTab.gate}
            </span>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed max-w-3xl">
            {currentTab.description}
          </p>

          {currentTab.id === 'limits' ? (
            <ul className="mt-6 grid gap-3 sm:grid-cols-2 text-sm text-slate-300">
              <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <strong className="block text-slate-100 mb-1">No Local Heavy ML</strong>
                512 MB RAM ceiling prevents running local transformer models; Layer 2 semantic
                classification uses optional external free-tier APIs (Groq → Cloudflare Workers AI)
                with deterministic Layer-1-only fallback.
              </li>
              <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <strong className="block text-slate-100 mb-1">Deterministic First</strong>
                Lockfile SHA-256 verification, Unicode inspection, and argument firewall rules run
                with zero network calls and cannot hallucinate.
              </li>
              <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <strong className="block text-slate-100 mb-1">Manifest Trust-On-First-Use</strong>
                Generating <code className="font-mono text-emerald-300">mcp-lock.json</code> pins
                initial tool definitions; human review is still required before approving initial
                hashes.
              </li>
              <li className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <strong className="block text-slate-100 mb-1">Stateless Single Container</strong>
                Designed for single-instance deployment; ephemeral in-memory audit logs reset on
                container restart.
              </li>
            </ul>
          ) : (
            <div className="mt-6 rounded-lg border border-dashed border-slate-700 bg-slate-950/60 p-5 text-xs font-mono text-slate-400">
              Gate 0 Foundation Shell active. Interactive {currentTab.label} modules will be wired in{' '}
              {currentTab.gate}.
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
