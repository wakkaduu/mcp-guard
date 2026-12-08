import type { InspectionSession } from '../domain/InspectionSession';
import { useStore } from '../hooks/useStore';
import { pad2 } from '../lib/format';
import { SectionHeader } from './SectionHeader';
import { VERDICT_BAR, VERDICT_PILL } from './tokens';

/** Two-word threat tag per preset, shown under the title. */
const THREAT_TAGS: Record<string, string> = {
  'clean-baseline': 'Read-only Tools',
  'owasp-mcp03-poisoning': 'OWASP MCP03',
  'unicode-tag-smuggling': 'U+E0000 Tags',
  'rug-pull-mutation': 'SHA-256 Diff',
  'cross-server-shadowing': 'Name Collision',
  'tools-call-firewall': 'CWE-22 + Secrets',
  'subtle-semantic-coercion': 'L2 Semantic',
};

export function SpecimenIndex({ session, className = '' }: { session: InspectionSession; className?: string }) {
  const { specimen } = useStore(session);
  const presets = session.presets;

  return (
    <nav aria-labelledby="specimens-heading" className={`flex flex-col bg-canvas ${className}`}>
      <SectionHeader id="specimens-heading" title="Specimens" meta={pad2(presets.length)} />
      <ol className="flex flex-col gap-px py-1.5">
        {presets.map((p) => {
          const active = p.id === specimen.presetId;
          const edited = active && specimen.text !== specimen.pristineText;
          const tag = THREAT_TAGS[p.id] ?? p.category;
          return (
            <li key={p.id} className="px-1.5">
              <button
                type="button"
                aria-current={active ? 'true' : undefined}
                onClick={() => session.selectPreset(p.id)}
                title={p.title}
                className={`relative grid w-full grid-cols-[20px_minmax(0,1fr)_auto] items-center gap-x-2 rounded-sm border py-1.5 pr-2 pl-3 text-left ${
                  active ? 'border-line bg-pane' : 'border-transparent hover:bg-pane/60'
                }`}
              >
                {active && (
                  <span
                    aria-hidden="true"
                    className={`absolute top-[-1px] bottom-[-1px] left-[-1px] w-[3px] rounded-l-sm ${VERDICT_BAR[p.expectedVerdict]}`}
                  />
                )}
                <span className="row-span-2 self-start pt-px font-mono text-[11px] text-muted tabular-nums">
                  {pad2(p.index)}
                </span>
                <span className={`truncate text-[12.5px] ${active ? 'font-semibold' : 'font-medium'}`}>
                  {p.shortLabel.replace(/^\d+\.\s*/, '')}
                </span>
                <span
                  className={`row-span-2 rounded-xs px-1.5 py-px font-mono text-[9.5px] font-semibold tracking-wider ${VERDICT_PILL[p.expectedVerdict]}`}
                  title={`Expected verdict: ${p.expectedVerdict}`}
                >
                  {p.expectedVerdict}
                </span>
                <span className="truncate font-mono text-[10.5px] text-muted">
                  {tag}
                  {edited && ' · edited'}
                </span>
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
