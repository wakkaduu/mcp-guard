import { useCallback, useEffect, useState } from 'react';
import { HeaderBar, type HealthConnectionState } from './components/HeaderBar';
import { LiveAuditFeed } from './components/LiveAuditFeed';
import { PlaygroundPanel } from './components/PlaygroundPanel';
import { fetchHealth, type HealthResponse } from './lib/api';

const CLI_WRAP_QUICKSTART = `# 1. Pin your MCP server's approved tool manifest (RFC 8785 + NFC SHA-256)
npx mcp-guard lock ./tools.json --server filesystem --out ./mcp-lock.json

# 2. Wrap any local stdio MCP server in enforce mode
npx mcp-guard wrap \\
  --server filesystem \\
  --lock ./mcp-lock.json \\
  --mode enforce \\
  -- npx -y @modelcontextprotocol/server-filesystem /workspace`;

const HTTP_PROXY_QUICKSTART = `# Proxy Streamable HTTP / JSON-RPC MCP traffic with SSRF guard + dual-layer inspection
curl -i -X POST http://127.0.0.1:8080/api/proxy/mcp \\
  -H "Content-Type: application/json" \\
  -H "x-mcp-target: https://mcp.example.com/mcp" \\
  -H "x-mcp-server-id: example-docs" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`;

export function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthState, setHealthState] = useState<HealthConnectionState>('loading');
  const [quickstartOpen, setQuickstartOpen] = useState<boolean>(false);
  const [copiedKey, setCopiedKey] = useState<'cli' | 'proxy' | null>(null);

  const loadHealth = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await fetchHealth(signal);
      setHealth(data);
      setHealthState('online');
    } catch {
      if (!signal?.aborted) {
        setHealthState('error');
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadHealth(controller.signal);

    const timer = window.setInterval(() => {
      void loadHealth();
    }, 15_000);

    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [loadHealth]);

  const handleCopySnippet = async (key: 'cli' | 'proxy', text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === key ? null : curr));
      }, 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <HeaderBar
        health={health}
        healthState={healthState}
        onRefreshHealth={() => void loadHealth()}
      />

      <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-6 px-4 py-5 sm:px-6">
        {/* 2-Column Security Operations Console: Playground (primary/left) + Live Audit Feed (right) */}
        <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <PlaygroundPanel onInspectionCompleted={() => void loadHealth()} />
          </div>
          <div className="lg:col-span-5">
            <LiveAuditFeed />
          </div>
        </div>

        {/* Collapsible CLI & Proxy Quickstart */}
        <section
          aria-labelledby="quickstart-heading"
          className="rounded-xl border border-slate-800/90 bg-slate-900/50"
        >
          <button
            type="button"
            id="quickstart-heading"
            aria-expanded={quickstartOpen}
            aria-controls="quickstart-body"
            onClick={() => setQuickstartOpen((prev) => !prev)}
            className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors hover:bg-slate-800/40 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 rounded-xl"
          >
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-300">
                CLI &amp; Proxy Quickstart
              </span>
              <span className="text-xs text-slate-400">
                Copyable commands for <code className="font-mono text-slate-300">mcp-guard wrap</code>{' '}
                (stdio) and <code className="font-mono text-slate-300">POST /api/proxy/mcp</code>{' '}
                (Streamable HTTP)
              </span>
            </div>
            <span className="font-mono text-xs text-slate-400">
              {quickstartOpen ? 'Hide ▲' : 'Expand ▼'}
            </span>
          </button>

          {quickstartOpen && (
            <div
              id="quickstart-body"
              className="grid grid-cols-1 gap-4 border-t border-slate-800/80 p-4 lg:grid-cols-2"
            >
              {/* Snippet 1: mcp-guard wrap */}
              <div className="rounded-lg border border-slate-800 bg-slate-950/90 p-3.5">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-200">
                    Local stdio Proxy (mcp-guard wrap)
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopySnippet('cli', CLI_WRAP_QUICKSTART)}
                    className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                  >
                    {copiedKey === 'cli' ? 'Copied!' : 'Copy'}
                  </button>
                </div>
                <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-emerald-200/95">
                  {CLI_WRAP_QUICKSTART}
                </pre>
              </div>

              {/* Snippet 2: POST /api/proxy/mcp */}
              <div className="rounded-lg border border-slate-800 bg-slate-950/90 p-3.5">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-200">
                    Streamable HTTP Reverse Proxy (POST /api/proxy/mcp)
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopySnippet('proxy', HTTP_PROXY_QUICKSTART)}
                    className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                  >
                    {copiedKey === 'proxy' ? 'Copied!' : 'Copy'}
                  </button>
                </div>
                <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-cyan-200/95">
                  {HTTP_PROXY_QUICKSTART}
                </pre>
              </div>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
