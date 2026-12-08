import { useMemo, useState, type KeyboardEvent } from 'react';
import {
  ApiHttpError,
  inspectPayload,
  type EngineMode,
  type FindingSeverity,
  type InspectEnvelopeResponse,
  type InspectRequest,
  type LockfileDiff,
  type McpLockfileV1,
  type McpTool,
  type SecurityFinding,
  type SemanticStatusLabel,
  type Verdict,
} from '../lib/api';
import {
  PLAYGROUND_SCENARIOS,
  countHiddenUnicodeCodePoints,
  type PlaygroundScenario,
} from '../lib/scenarios';

export interface PlaygroundPanelProps {
  onInspectionCompleted?: () => void;
}

function serializeScenario(scenario: PlaygroundScenario): string {
  return JSON.stringify(scenario.request, null, 2);
}

function verdictBadgeClasses(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300 shadow-[0_0_20px_rgba(16,185,129,0.16)]';
    case 'WARN':
      return 'border-amber-500/50 bg-amber-500/15 text-amber-300 shadow-[0_0_20px_rgba(245,158,11,0.16)]';
    case 'BLOCK':
      return 'border-rose-500/60 bg-rose-500/15 text-rose-300 shadow-[0_0_20px_rgba(244,63,94,0.2)]';
  }
}

function expectedChipDotClasses(verdict: Verdict): string {
  switch (verdict) {
    case 'ALLOW':
      return 'bg-emerald-400';
    case 'WARN':
      return 'bg-amber-400';
    case 'BLOCK':
      return 'bg-rose-400';
  }
}

function severityBadgeClasses(severity: FindingSeverity): string {
  switch (severity) {
    case 'CRITICAL':
      return 'border-rose-500/60 bg-rose-500/20 text-rose-200';
    case 'HIGH':
      return 'border-orange-500/50 bg-orange-500/15 text-orange-300';
    case 'MEDIUM':
      return 'border-amber-500/50 bg-amber-500/15 text-amber-300';
    case 'LOW':
      return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
    case 'INFO':
      return 'border-slate-600 bg-slate-800 text-slate-300';
  }
}

function semanticBadgeClasses(label: SemanticStatusLabel): string {
  switch (label) {
    case 'ok':
      return 'border-cyan-500/45 bg-cyan-500/15 text-cyan-200';
    case 'cached':
      return 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200';
    case 'degraded':
      return 'border-amber-500/50 bg-amber-500/15 text-amber-200';
    case 'skipped':
      return 'border-slate-700 bg-slate-800/90 text-slate-300';
  }
}

function riskBarColor(score: number): string {
  if (score >= 70) return 'bg-rose-500';
  if (score >= 25) return 'bg-amber-400';
  if (score > 0) return 'bg-sky-400';
  return 'bg-emerald-400';
}

/**
 * Normalizes editor JSON into a valid `POST /api/inspect` request body.
 * Supports either an envelope `{ serverId, payload, lockfile?, registry? }`
 * or a raw MCP `tools/list` / `tools/call` / tool-array payload pasted directly.
 */
function buildInspectRequestFromEditor(
  rawText: string,
  mode: EngineMode,
  enableSemantic: boolean,
  fallbackServerId: string,
): InspectRequest {
  const parsed: unknown = JSON.parse(rawText);

  if (
    typeof parsed === 'object' &&
    parsed !== null &&
    !Array.isArray(parsed) &&
    Object.hasOwn(parsed, 'payload')
  ) {
    const obj = parsed as Record<string, unknown>;
    const serverId =
      typeof obj['serverId'] === 'string' && obj['serverId'].trim().length > 0
        ? obj['serverId'].trim()
        : fallbackServerId;

    const req: InspectRequest = {
      serverId,
      mode,
      enableSemantic,
      payload: obj['payload'],
    };

    if (obj['lockfile'] !== undefined) {
      req.lockfile = obj['lockfile'] as McpLockfileV1;
    }
    if (obj['registry'] !== undefined) {
      req.registry = obj['registry'] as Record<string, McpTool[]>;
    }
    return req;
  }

  return {
    serverId: fallbackServerId,
    mode,
    enableSemantic,
    payload: parsed,
  };
}

function LockfileDiffViewer({ diff }: { diff: LockfileDiff }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/90 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 pb-2.5">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200">
            Lockfile SHA-256 Verification
          </span>
          <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
            server: {diff.serverId}
          </span>
        </div>
        <span
          className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
            diff.manifestMatch
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : 'border-rose-500/50 bg-rose-500/15 text-rose-300'
          }`}
        >
          {diff.manifestMatch ? 'MANIFEST MATCH' : 'CRYPTOGRAPHIC DRIFT'}
        </span>
      </div>

      {/* Server-wide manifest digest comparison */}
      <div className="mt-3 space-y-1.5 font-mono text-xs">
        {diff.expectedManifestSha256 && (
          <div className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-2 rounded bg-slate-900/80 px-2.5 py-1.5">
            <span className="shrink-0 text-slate-400">Pinned Manifest:</span>
            <span className="break-all text-emerald-300">{diff.expectedManifestSha256}</span>
          </div>
        )}
        <div className="flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-2 rounded bg-slate-900/80 px-2.5 py-1.5">
          <span className="shrink-0 text-slate-400">Actual Manifest:</span>
          <span
            className={`break-all ${
              diff.manifestMatch ? 'text-emerald-300' : 'text-rose-300'
            }`}
          >
            {diff.actualManifestSha256}
          </span>
        </div>
      </div>

      {/* Tool drift pills */}
      <div className="mt-3 flex flex-wrap gap-2 text-xs">
        {diff.unchangedTools.map((tool) => (
          <span
            key={`ok-${tool}`}
            className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300"
          >
            ✓ {tool} (unchanged)
          </span>
        ))}
        {diff.addedTools.map((tool) => (
          <span
            key={`add-${tool}`}
            className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-300"
          >
            + {tool} (unpinned)
          </span>
        ))}
        {diff.removedTools.map((tool) => (
          <span
            key={`rem-${tool}`}
            className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-400"
          >
            - {tool} (removed)
          </span>
        ))}
      </div>

      {/* Per-tool SHA-256 mutation diffs */}
      {diff.mutatedTools.length > 0 && (
        <div className="mt-3 space-y-2.5">
          {diff.mutatedTools.map((mut, idx) => (
            <div
              key={`${mut.toolName}-${idx}`}
              className="rounded-md border border-rose-500/35 bg-rose-950/20 p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-rose-200">
                  Tool Mutated: {mut.toolName}
                </span>
                <div className="flex flex-wrap gap-1">
                  {mut.changedFields.map((field) => (
                    <span
                      key={field}
                      className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] text-rose-200"
                    >
                      Δ {field}
                    </span>
                  ))}
                </div>
              </div>
              <div className="mt-2 space-y-1 font-mono text-[11px]">
                <div className="rounded bg-emerald-950/35 px-2 py-1 text-emerald-300 break-all">
                  <span className="select-none text-emerald-500 mr-2">- expected</span>
                  {mut.expectedSha256}
                </div>
                <div className="rounded bg-rose-950/45 px-2 py-1 text-rose-300 break-all">
                  <span className="select-none text-rose-400 mr-2">+ actual  </span>
                  {mut.actualSha256}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function FindingItemCard({ finding }: { finding: SecurityFinding }) {
  const rationale =
    typeof finding.evidence?.['rationale'] === 'string'
      ? finding.evidence['rationale']
      : undefined;

  return (
    <li className="rounded-lg border border-slate-800 bg-slate-950/90 p-3.5">
      {/* Metadata badges row */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider ${severityBadgeClasses(
            finding.severity,
          )}`}
        >
          {finding.severity}
        </span>
        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-200">
          {finding.code}
        </span>
        <span
          className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
            finding.layer === 'layer2_semantic'
              ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
              : 'border-slate-700/80 bg-slate-900/70 text-slate-400'
          }`}
        >
          {finding.layer === 'layer2_semantic' ? 'L2 Semantic' : 'L1 Deterministic'}
        </span>
        {finding.toolName && (
          <span className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
            tool: {finding.toolName}
          </span>
        )}
        {finding.fieldPath && (
          <span className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-amber-200/90">
            path: {finding.fieldPath}
          </span>
        )}
      </div>

      {/* Plain-text title & message (strictly React text nodes, zero HTML injection) */}
      <h4 className="mt-2 text-sm font-semibold text-slate-100">{finding.title}</h4>
      <p className="mt-1 text-xs leading-relaxed text-slate-300 break-words">{finding.message}</p>

      {/* Highlighted revealedText callout for invisible Unicode smuggling */}
      {finding.revealedText !== undefined && finding.revealedText.length > 0 && (
        <div className="mt-2.5 rounded-md border border-amber-500/45 bg-amber-950/25 p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-amber-300">
              Revealed Hidden Unicode Payload
            </span>
            {finding.codePoints && finding.codePoints.length > 0 && (
              <span className="font-mono text-[10px] text-amber-200/80">
                {finding.codePoints.slice(0, 6).join(' ')}
                {finding.codePoints.length > 6 ? ` +${finding.codePoints.length - 6} more` : ''}
              </span>
            )}
          </div>
          <pre className="mt-1.5 whitespace-pre-wrap break-words rounded bg-slate-950/90 p-2 font-mono text-xs text-amber-100">
            {finding.revealedText}
          </pre>
        </div>
      )}

      {/* Code points list when revealedText is not set */}
      {(!finding.revealedText || finding.revealedText.length === 0) &&
        finding.codePoints &&
        finding.codePoints.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1">
            {finding.codePoints.slice(0, 12).map((cp, idx) => (
              <span
                key={`${cp}-${idx}`}
                className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-200"
              >
                {cp}
              </span>
            ))}
          </div>
        )}

      {/* Plain-text Layer 2 rationale callout when present */}
      {rationale && (
        <div className="mt-2.5 rounded-md border border-cyan-500/35 bg-cyan-950/20 p-2.5">
          <span className="block font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
            Layer 2 Classifier Rationale (Redacted Plain Text)
          </span>
          <p className="mt-1 font-mono text-xs text-cyan-100 break-words">{rationale}</p>
        </div>
      )}

      {/* Redacted structured evidence */}
      {finding.evidence && Object.keys(finding.evidence).length > 0 && (
        <details className="mt-2.5 group">
          <summary className="cursor-pointer select-none font-mono text-[11px] text-slate-400 hover:text-slate-200">
            Redacted Evidence ({Object.keys(finding.evidence).length} fields)
          </summary>
          <pre className="mt-1.5 overflow-x-auto rounded border border-slate-800/90 bg-slate-900/90 p-2.5 font-mono text-[11px] leading-relaxed text-slate-300">
            {JSON.stringify(finding.evidence, null, 2)}
          </pre>
        </details>
      )}
    </li>
  );
}

export function PlaygroundPanel({ onInspectionCompleted }: PlaygroundPanelProps) {
  const defaultScenario = PLAYGROUND_SCENARIOS[0]!;
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(defaultScenario.id);
  const [editorText, setEditorText] = useState<string>(() => serializeScenario(defaultScenario));
  const [mode, setMode] = useState<EngineMode>('enforce');
  const [enableSemantic, setEnableSemantic] = useState<boolean>(true);

  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [inspection, setInspection] = useState<InspectEnvelopeResponse | null>(null);

  const activeScenario = useMemo(
    () =>
      PLAYGROUND_SCENARIOS.find((item) => item.id === selectedScenarioId) ?? defaultScenario,
    [selectedScenarioId, defaultScenario],
  );

  const hiddenUnicode = useMemo(() => countHiddenUnicodeCodePoints(editorText), [editorText]);

  const handleSelectScenario = (scenario: PlaygroundScenario) => {
    setSelectedScenarioId(scenario.id);
    setEditorText(serializeScenario(scenario));
    setErrorMessage(null);
  };

  const handleFormatJson = () => {
    try {
      const parsed: unknown = JSON.parse(editorText);
      setEditorText(JSON.stringify(parsed, null, 2));
      setErrorMessage(null);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? `Invalid JSON syntax: ${err.message}` : 'Invalid JSON syntax',
      );
    }
  };

  const handleResetPreset = () => {
    setEditorText(serializeScenario(activeScenario));
    setErrorMessage(null);
  };

  const handleRunInspection = async () => {
    setErrorMessage(null);
    let requestBody: InspectRequest;
    try {
      requestBody = buildInspectRequestFromEditor(
        editorText,
        mode,
        enableSemantic,
        activeScenario.request.serverId ?? 'playground',
      );
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? `JSON Parse Error: ${err.message}` : 'Invalid JSON in editor',
      );
      return;
    }

    setIsRunning(true);
    try {
      const response = await inspectPayload(requestBody);
      setInspection(response);
      onInspectionCompleted?.();
    } catch (err) {
      if (err instanceof ApiHttpError) {
        const retrySuffix =
          err.retryAfterSec !== undefined ? ` (retry in ${err.retryAfterSec}s)` : '';
        setErrorMessage(`HTTP ${err.status}: ${err.message}${retrySuffix}`);
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'Inspection request failed');
      }
    } finally {
      setIsRunning(false);
    }
  };

  const handleEditorKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      event.preventDefault();
      if (!isRunning) {
        void handleRunInspection();
      }
    }
  };

  const result = inspection?.result;
  const semanticHeader = inspection?.semanticHeader ?? 'skipped';

  return (
    <section
      aria-labelledby="playground-heading"
      className="flex flex-col gap-4 rounded-xl border border-slate-800/90 bg-slate-900/60 p-4 shadow-lg sm:p-5"
    >
      {/* Panel header */}
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-800/80 pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 id="playground-heading" className="text-base font-semibold text-white sm:text-lg">
              Interactive MCP Attack Playground
            </h2>
            <span className="rounded border border-slate-700 bg-slate-800/90 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              POST /api/inspect
            </span>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Select a live attack preset or paste any MCP <code className="font-mono text-slate-300">tools/list</code> or{' '}
            <code className="font-mono text-slate-300">tools/call</code> JSON payload.
          </p>
        </div>
      </div>

      {/* 7 One-click scenario selector chips */}
      <div role="group" aria-label="Attack and baseline presets" className="flex flex-wrap gap-1.5">
        {PLAYGROUND_SCENARIOS.map((scenario) => {
          const isSelected = scenario.id === selectedScenarioId;
          return (
            <button
              key={scenario.id}
              type="button"
              aria-pressed={isSelected}
              onClick={() => handleSelectScenario(scenario)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                isSelected
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200 shadow-[0_0_12px_rgba(16,185,129,0.15)]'
                  : 'border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700 hover:bg-slate-800/70 hover:text-white'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${expectedChipDotClasses(
                  scenario.expectedVerdict,
                )}`}
                aria-hidden="true"
              />
              <span>{scenario.shortLabel}</span>
            </button>
          );
        })}
      </div>

      {/* Active scenario context banner */}
      <div className="rounded-lg border border-slate-800/90 bg-slate-950/70 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-slate-100">{activeScenario.title}</span>
          <div className="flex items-center gap-1.5">
            <span className="rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
              {activeScenario.category}
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                activeScenario.expectedVerdict === 'ALLOW'
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                  : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
              }`}
            >
              Expected: {activeScenario.expectedVerdict}
            </span>
          </div>
        </div>
        <p className="mt-1 text-xs leading-relaxed text-slate-400">{activeScenario.summary}</p>
      </div>

      {/* Editable JSON Payload Editor */}
      <div className="flex flex-col gap-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="mcp-payload-editor"
            className="font-mono text-xs font-medium text-slate-300"
          >
            Inspection Request JSON <span className="text-slate-500">(⌘/Ctrl+Enter to run)</span>
          </label>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={handleFormatJson}
              className="rounded border border-slate-700/80 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-slate-600 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              Format JSON
            </button>
            <button
              type="button"
              onClick={handleResetPreset}
              className="rounded border border-slate-700/80 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-slate-600 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              Reset Preset
            </button>
          </div>
        </div>

        <textarea
          id="mcp-payload-editor"
          value={editorText}
          onChange={(e) => setEditorText(e.target.value)}
          onKeyDown={handleEditorKeyDown}
          spellCheck={false}
          rows={13}
          className="w-full resize-y rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100 placeholder-slate-600 shadow-inner focus:border-emerald-500/60 focus:outline-none focus:ring-1 focus:ring-emerald-500/60"
        />

        {hiddenUnicode.count > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-950/25 px-3 py-1.5 text-[11px] text-amber-200">
            <span>
              Buffer contains <strong>{hiddenUnicode.count}</strong> zero-width / invisible Unicode
              code points ({hiddenUnicode.samples.join(', ')}) hidden inside string literals.
            </span>
            <span className="font-mono text-[10px] uppercase text-amber-300">
              Stealth Plane 14 / BiDi
            </span>
          </div>
        )}
      </div>

      {/* Controls bar: Mode toggle + Layer 2 Semantic checkbox + Run Inspection CTA */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/80 p-3">
        <div className="flex flex-wrap items-center gap-4">
          {/* Enforce / Audit mode toggle */}
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs text-slate-400">Mode:</span>
            <div
              role="group"
              aria-label="Inspection enforcement mode"
              className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5"
            >
              {(['enforce', 'audit'] as const).map((option) => {
                const active = mode === option;
                return (
                  <button
                    key={option}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setMode(option)}
                    className={`rounded-md px-2.5 py-1 font-mono text-xs font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                      active
                        ? option === 'enforce'
                          ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                          : 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {option}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Enable Layer 2 Semantic checkbox */}
          <label className="inline-flex cursor-pointer items-center gap-2 select-none text-xs text-slate-200">
            <input
              type="checkbox"
              checked={enableSemantic}
              onChange={(e) => setEnableSemantic(e.target.checked)}
              className="h-4 w-4 rounded border-slate-700 bg-slate-900 text-emerald-500 focus:ring-2 focus:ring-emerald-400 focus:ring-offset-0"
            />
            <span>Enable Layer 2 Semantic</span>
          </label>
        </div>

        {/* Primary Run Inspection button */}
        <button
          type="button"
          onClick={() => void handleRunInspection()}
          disabled={isRunning}
          className="inline-flex items-center justify-center gap-2 rounded-lg border border-emerald-400/50 bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 shadow-[0_0_20px_rgba(16,185,129,0.28)] transition-all hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300"
        >
          {isRunning ? (
            <>
              <span
                className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-slate-950 border-t-transparent"
                aria-hidden="true"
              />
              <span>Inspecting…</span>
            </>
          ) : (
            <>
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.3"
                className="h-3.5 w-3.5"
                aria-hidden="true"
              >
                <path strokeLinecap="round" strokeLinejoin="round" d="M5 3l14 9-14 9V3z" />
              </svg>
              <span>Run Inspection</span>
            </>
          )}
        </button>
      </div>

      {/* Error banner */}
      {errorMessage && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/50 bg-rose-950/35 px-3.5 py-2.5 font-mono text-xs text-rose-200"
        >
          {errorMessage}
        </div>
      )}

      {/* Result Card */}
      {result ? (
        <div
          aria-live="polite"
          className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-slate-950/75 p-4"
        >
          {/* Top Verdict + Risk Score + Latency + Semantic header strip */}
          <div className="flex flex-col gap-4 border-b border-slate-800/90 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-3">
              <span
                className={`inline-flex items-center rounded-lg border px-3.5 py-1.5 font-mono text-lg font-bold tracking-wider ${verdictBadgeClasses(
                  result.verdict,
                )}`}
              >
                {result.verdict}
              </span>
              <div className="flex flex-col gap-0.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-xs font-semibold text-slate-200">
                    server: {result.serverId}
                  </span>
                  <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                    mode: {result.mode}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-slate-400">
                  <span className="tabular-nums text-slate-300">
                    {result.durationMs.toFixed(2)} ms
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {result.findings.length}{' '}
                    {result.findings.length === 1 ? 'finding' : 'findings'}
                  </span>
                </div>
              </div>
            </div>

            {/* Semantic header badge */}
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-xs ${semanticBadgeClasses(
                  semanticHeader,
                )}`}
                title={
                  result.semantic?.reason
                    ? `Layer 2 detail: ${result.semantic.reason}`
                    : 'HTTP x-mcp-guard-semantic response header'
                }
              >
                <span className="text-slate-400">x-mcp-guard-semantic:</span>
                <span className="font-bold">{semanticHeader}</span>
                {result.semantic && result.semantic.provider !== 'none' && (
                  <span className="opacity-80">({result.semantic.provider})</span>
                )}
              </span>
              {result.semantic?.reason && (
                <span className="rounded border border-slate-800 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-400">
                  {result.semantic.reason}
                </span>
              )}
            </div>
          </div>

          {/* Risk Score bar (0-100) */}
          <div>
            <div className="mb-1.5 flex items-center justify-between font-mono text-xs">
              <span className="text-slate-400">Composite Risk Score</span>
              <span
                className={`font-bold tabular-nums ${
                  result.riskScore >= 70
                    ? 'text-rose-300'
                    : result.riskScore >= 25
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                }`}
              >
                {result.riskScore} / 100
              </span>
            </div>
            <div
              role="progressbar"
              aria-valuenow={result.riskScore}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Inspection risk score"
              className="h-2.5 w-full overflow-hidden rounded-full border border-slate-800 bg-slate-900"
            >
              <div
                className={`h-full transition-all duration-300 ${riskBarColor(result.riskScore)}`}
                style={{ width: `${Math.min(100, Math.max(2, result.riskScore))}%` }}
              />
            </div>
          </div>

          {/* Lockfile SHA-256 Diff Viewer (when present) */}
          {result.lockfileDiff && <LockfileDiffViewer diff={result.lockfileDiff} />}

          {/* Structured Findings list */}
          <div>
            <h3 className="mb-2.5 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
              Security Findings ({result.findings.length})
            </h3>
            {result.findings.length === 0 ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3.5 text-xs text-emerald-200">
                Zero deterministic or semantic threats detected. Payload passed canonicalization,
                raw Unicode inspection, OWASP MCP03/MCP05 rules, and secret exfiltration checks.
              </div>
            ) : (
              <ul className="space-y-2.5">
                {result.findings.map((finding, idx) => (
                  <FindingItemCard key={`${finding.code}-${idx}`} finding={finding} />
                ))}
              </ul>
            )}
          </div>
        </div>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-950/40 p-5 text-center text-xs text-slate-400">
          Choose any of the 7 attack or baseline presets above and click{' '}
          <strong className="font-semibold text-emerald-300">Run Inspection</strong> to evaluate
          through MCP-Guard&apos;s dual-layer pipeline.
        </div>
      )}
    </section>
  );
}
