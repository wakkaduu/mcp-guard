import { useEffect, useRef, useState } from 'react';

const SNIPPETS = [
  {
    id: 'lock',
    label: 'Pin the approved tool manifest',
    note: 'RFC 8785 canonical JSON, NFC, SHA-256.',
    code: 'npx mcp-guard lock ./tools-list.json --server filesystem --out ./mcp-lock.json',
  },
  {
    id: 'wrap',
    label: 'Wrap a local stdio server in enforce mode',
    note: 'Blocks poisoned manifests, rug-pulls and unsafe tools/call arguments.',
    code: [
      'npx mcp-guard wrap \\',
      '  --server filesystem \\',
      '  --lock ./mcp-lock.json \\',
      '  --mode enforce \\',
      '  --audit-file ./mcp-audit.jsonl \\',
      '  -- npx -y @modelcontextprotocol/server-filesystem /workspace',
    ].join('\n'),
  },
  {
    id: 'mcp-json',
    label: 'Claude Desktop / Cursor mcp.json',
    note: 'Drop-in replacement for the server entry.',
    code: JSON.stringify(
      {
        mcpServers: {
          filesystem: {
            command: 'npx',
            args: [
              'mcp-guard', 'wrap', '--server', 'filesystem', '--lock', './mcp-lock.json',
              '--mode', 'enforce', '--', 'npx', '-y', '@modelcontextprotocol/server-filesystem', '/workspace',
            ],
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 'proxy',
    label: 'Streamable HTTP reverse proxy',
    note: 'SSRF guard plus dual-layer inspection on POST /api/proxy/mcp.',
    code: [
      'curl -i -X POST http://127.0.0.1:8080/api/proxy/mcp \\',
      '  -H "Content-Type: application/json" \\',
      '  -H "x-mcp-target: https://mcp.example.com/mcp" \\',
      '  -H "x-mcp-server-id: example-docs" \\',
      `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
    ].join('\n'),
  },
] as const;

export function CliDrawer({ onClose }: { onClose: () => void }) {
  const [copied, setCopied] = useState<string | null>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      previouslyFocused?.focus();
    };
  }, [onClose]);

  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      window.setTimeout(() => setCopied((c) => (c === id ? null : c)), 1600);
    } catch {
      // Clipboard API unavailable outside secure contexts.
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-ink/30" onClick={onClose}>
      <aside
        id="cli-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cli-drawer-title"
        onClick={(e) => e.stopPropagation()}
        className="flex h-full w-full max-w-[580px] flex-col border-l border-line bg-pane"
      >
        <div className="flex h-11 shrink-0 items-center justify-between border-b border-line pl-5">
          <div>
            <h2 id="cli-drawer-title" className="text-[14px] font-semibold">
              CLI &amp; Proxy
            </h2>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            className="h-full border-l border-line px-4 text-[12px] font-medium text-muted hover:bg-sunken hover:text-ink"
          >
            Close <kbd className="ml-1 font-mono text-[11px]">Esc</kbd>
          </button>
        </div>
        <ol className="flex-1 divide-y divide-line overflow-y-auto">
          {SNIPPETS.map((s, i) => (
            <li key={s.id} className="px-5 py-4">
              <div className="flex items-baseline gap-3">
                <span className="font-mono text-[12px] text-muted tabular-nums">0{i + 1}</span>
                <div className="min-w-0 flex-1">
                  <h3 className="text-[13px] font-semibold">{s.label}</h3>
                  <p className="text-[12.5px] text-muted">{s.note}</p>
                </div>
                <button
                  type="button"
                  onClick={() => void copy(s.id, s.code)}
                  aria-live="polite"
                  className="inline-flex h-7 items-center rounded-xs border border-line px-2.5 text-[12px] font-medium hover:border-ink"
                >
                  {copied === s.id ? 'Copied ✓' : 'Copy'}
                </button>
              </div>
              <pre className="code-well on-dark mt-3 overflow-x-auto rounded-xs bg-code p-3 font-mono text-[12px] leading-relaxed text-code-text">
                {s.code}
              </pre>
            </li>
          ))}
        </ol>
      </aside>
    </div>
  );
}
