import {
  ApiHttpError,
  inspectPayload,
  type AuditDirection,
  type AuditEvent,
  type AuditTransport,
  type EngineMode,
  type InspectRequest,
  type LockfileDiff,
  type McpLockfileV1,
  type McpTool,
  type SecurityFinding,
  type SemanticInspectionMetadata,
  type SemanticStatusLabel,
  type Verdict,
} from '../lib/api';
import {
  PLAYGROUND_SCENARIOS,
  countHiddenUnicodeCodePoints,
  type PlaygroundScenario,
} from '../lib/scenarios';
import { Store, errorMessage, isAbortError } from './Store';

/** The object under inspection: a preset (or edited preset) plus run options. */
export interface Specimen {
  readonly presetId: string;
  readonly index: number;
  readonly title: string;
  readonly category: string;
  readonly summary: string;
  readonly expectedVerdict: Verdict;
  readonly fallbackServerId: string;
  readonly text: string;
  readonly pristineText: string;
  readonly mode: EngineMode;
  readonly enableSemantic: boolean;
}

export interface HiddenUnicodeScan {
  readonly count: number;
  readonly samples: readonly string[];
}

export interface WireOrigin {
  readonly id: string;
  readonly timestamp: string;
  readonly transport: AuditTransport;
  readonly direction: AuditDirection;
  readonly method: string;
  readonly toolName: string | null;
}

/** What an inspection ruling was computed from, used to flag stale rulings. */
export interface RulingBasis {
  readonly presetId: string;
  readonly text: string;
  readonly mode: EngineMode;
  readonly enableSemantic: boolean;
}

/** The engine's decision about a specimen or a recorded wire event. */
export interface Ruling {
  /** Monotonic per session; changes whenever a new ruling is loaded. */
  readonly id: number;
  readonly source: 'inspection' | 'wire';
  readonly verdict: Verdict;
  readonly blocked: boolean;
  readonly riskScore: number;
  readonly durationMs: number;
  readonly serverId: string;
  readonly mode: EngineMode | null;
  readonly findings: readonly SecurityFinding[];
  readonly lockfileDiff: LockfileDiff | null;
  readonly semanticHeader: SemanticStatusLabel | null;
  readonly semantic: SemanticInspectionMetadata | null;
  readonly specimenTitle: string | null;
  readonly wire: WireOrigin | null;
  readonly basis: RulingBasis | null;
}

export type SyntaxState = { readonly ok: true } | { readonly ok: false; readonly message: string };

/**
 * `current`: the ruling matches the editor. `edited`: same specimen, but text or
 * options changed since. `other`: a different specimen is open. `wire`: the ruling
 * came from the Wire Log and is not tied to the editor.
 */
export type RulingFreshness = 'current' | 'edited' | 'other' | 'wire';

export type RunState =
  | { readonly status: 'idle' }
  | { readonly status: 'running' }
  | { readonly status: 'error'; readonly message: string };

export interface InspectionSnapshot {
  readonly specimen: Specimen;
  readonly hidden: HiddenUnicodeScan;
  readonly syntax: SyntaxState;
  readonly run: RunState;
  readonly ruling: Ruling | null;
  readonly selectedWireEventId: string | null;
}

export interface InspectionSessionOptions {
  presets?: readonly PlaygroundScenario[];
  inspector?: typeof inspectPayload;
  /** Preset selected on construction; defaults to the first preset. */
  initialPresetId?: string;
  onRuling?: (ruling: Ruling) => void;
}

const IDLE: RunState = { status: 'idle' };

/**
 * Owns the active Specimen, the in-flight `POST /api/inspect` (with an
 * AbortController so a newer run or cancel supersedes it) and the active Ruling,
 * which can also be loaded from any Wire Log event.
 */
export class InspectionSession extends Store<InspectionSnapshot> {
  readonly #presets: readonly PlaygroundScenario[];
  readonly #inspector: typeof inspectPayload;
  readonly #onRuling: ((ruling: Ruling) => void) | undefined;
  #inflight: AbortController | null = null;
  #bootstrapped = false;
  #rulingSeq = 0;

  constructor(options: InspectionSessionOptions = {}) {
    const presets = options.presets ?? PLAYGROUND_SCENARIOS;
    const initial =
      presets.find((p) => p.id === options.initialPresetId) ?? presets[0];
    if (!initial) throw new Error('InspectionSession requires at least one preset');
    const specimen = specimenFromPreset(initial, 'enforce', true);
    super({
      specimen,
      hidden: scan(specimen.text),
      syntax: checkSyntax(specimen.text),
      run: IDLE,
      ruling: null,
      selectedWireEventId: null,
    });
    this.#presets = presets;
    this.#inspector = options.inspector ?? inspectPayload;
    this.#onRuling = options.onRuling;
  }

  get presets(): readonly PlaygroundScenario[] {
    return this.#presets;
  }

  selectPreset(presetId: string): void {
    const preset = this.#presets.find((p) => p.id === presetId);
    if (!preset) return;
    const { mode, enableSemantic } = this.state.specimen;
    const specimen = specimenFromPreset(preset, mode, enableSemantic);
    this.setState({
      specimen,
      hidden: scan(specimen.text),
      syntax: checkSyntax(specimen.text),
      run: this.#settledRun(),
    });
  }

  editText(text: string): void {
    this.setState((prev) => ({
      ...prev,
      specimen: { ...prev.specimen, text },
      hidden: scan(text),
      syntax: checkSyntax(text),
      run: prev.run.status === 'error' ? IDLE : prev.run,
    }));
  }

  setMode(mode: EngineMode): void {
    this.setState((prev) => ({ ...prev, specimen: { ...prev.specimen, mode } }));
  }

  setEnableSemantic(enableSemantic: boolean): void {
    this.setState((prev) => ({ ...prev, specimen: { ...prev.specimen, enableSemantic } }));
  }

  resetToPreset(): void {
    this.editText(this.state.specimen.pristineText);
  }

  formatJson(): void {
    try {
      const parsed: unknown = JSON.parse(this.state.specimen.text);
      this.editText(JSON.stringify(parsed, null, 2));
    } catch (err) {
      this.setState({
        run: { status: 'error', message: `Invalid JSON: ${errorMessage(err, 'syntax error')}` },
      });
    }
  }

  async inspect(): Promise<void> {
    const { specimen } = this.state;
    let request: InspectRequest;
    try {
      request = buildInspectRequest(
        specimen.text,
        specimen.mode,
        specimen.enableSemantic,
        specimen.fallbackServerId,
      );
    } catch (err) {
      this.setState({
        run: { status: 'error', message: `Invalid JSON: ${errorMessage(err, 'syntax error')}` },
      });
      return;
    }

    this.#inflight?.abort();
    const controller = new AbortController();
    this.#inflight = controller;
    this.setState({ run: { status: 'running' } });

    try {
      const envelope = await this.#inspector(request, controller.signal);
      if (controller.signal.aborted) return;
      const { result } = envelope;
      const ruling: Ruling = {
        id: ++this.#rulingSeq,
        source: 'inspection',
        verdict: result.verdict,
        blocked: result.verdict === 'BLOCK' && result.mode === 'enforce',
        riskScore: result.riskScore,
        durationMs: result.durationMs,
        serverId: result.serverId,
        mode: result.mode,
        findings: result.findings,
        lockfileDiff: result.lockfileDiff ?? null,
        semanticHeader: envelope.semanticHeader,
        semantic: result.semantic ?? null,
        specimenTitle: specimen.title,
        wire: null,
        basis: {
          presetId: specimen.presetId,
          text: specimen.text,
          mode: specimen.mode,
          enableSemantic: specimen.enableSemantic,
        },
      };
      this.setState({ ruling, run: IDLE, selectedWireEventId: null });
      this.#onRuling?.(ruling);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      let message = errorMessage(err, 'Inspection request failed');
      if (err instanceof ApiHttpError) {
        const retry = err.retryAfterSec !== undefined ? ` Retry in ${err.retryAfterSec}s.` : '';
        message = `HTTP ${err.status}: ${err.message}.${retry}`;
      }
      this.setState({ run: { status: 'error', message } });
    } finally {
      if (this.#inflight === controller) this.#inflight = null;
    }
  }

  /**
   * Runs the initial specimen once per session so the workbench never boots empty.
   * Idempotent, so React StrictMode's double effect does not fire two requests.
   */
  bootstrap(): void {
    if (this.#bootstrapped) return;
    this.#bootstrapped = true;
    void this.inspect();
  }

  cancel(): void {
    if (!this.#inflight) return;
    this.#inflight.abort();
    this.#inflight = null;
    this.setState({ run: IDLE });
  }

  /** Loads a recorded audit event's ruling into the Ruling pane. */
  selectWireEvent(event: AuditEvent): void {
    const ruling: Ruling = {
      id: ++this.#rulingSeq,
      source: 'wire',
      verdict: event.verdict,
      blocked: event.blocked,
      riskScore: event.riskScore,
      durationMs: event.durationMs,
      serverId: event.serverId,
      mode: null,
      findings: event.findings,
      lockfileDiff: null,
      semanticHeader: null,
      semantic: null,
      specimenTitle: null,
      wire: {
        id: event.id,
        timestamp: event.timestamp,
        transport: event.transport,
        direction: event.direction,
        method: event.method,
        toolName: event.toolName ?? null,
      },
      basis: null,
    };
    this.setState({ ruling, selectedWireEventId: event.id });
  }

  #settledRun(): RunState {
    return this.state.run.status === 'running' ? this.state.run : IDLE;
  }
}

/** Whether the active ruling still describes what is in the editor. */
export function rulingFreshness(snapshot: InspectionSnapshot): RulingFreshness | null {
  const { ruling, specimen } = snapshot;
  if (!ruling) return null;
  if (!ruling.basis) return 'wire';
  if (ruling.basis.presetId !== specimen.presetId) return 'other';
  const same =
    ruling.basis.text === specimen.text &&
    ruling.basis.mode === specimen.mode &&
    ruling.basis.enableSemantic === specimen.enableSemantic;
  return same ? 'current' : 'edited';
}

function checkSyntax(text: string): SyntaxState {
  try {
    JSON.parse(text);
    return { ok: true };
  } catch (err) {
    return { ok: false, message: errorMessage(err, 'Invalid JSON') };
  }
}

function specimenFromPreset(
  preset: PlaygroundScenario,
  mode: EngineMode,
  enableSemantic: boolean,
): Specimen {
  const text = JSON.stringify(preset.request, null, 2);
  return {
    presetId: preset.id,
    index: preset.index,
    title: preset.title,
    category: preset.category,
    summary: preset.summary,
    expectedVerdict: preset.expectedVerdict,
    fallbackServerId: preset.request.serverId ?? 'playground',
    text,
    pristineText: text,
    mode,
    enableSemantic,
  };
}

function scan(text: string): HiddenUnicodeScan {
  return countHiddenUnicodeCodePoints(text);
}

/**
 * Normalizes editor JSON into a `POST /api/inspect` body. Accepts an envelope
 * `{ serverId, payload, lockfile?, registry? }` or a raw MCP payload.
 */
export function buildInspectRequest(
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
    const req: InspectRequest = { serverId, mode, enableSemantic, payload: obj['payload'] };
    if (obj['lockfile'] !== undefined) req.lockfile = obj['lockfile'] as McpLockfileV1;
    if (obj['registry'] !== undefined) req.registry = obj['registry'] as Record<string, McpTool[]>;
    return req;
  }

  return { serverId: fallbackServerId, mode, enableSemantic, payload: parsed };
}
