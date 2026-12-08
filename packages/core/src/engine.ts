import { AsyncLocalStorage } from 'node:async_hooks';
import { inspectToolCallArguments } from './argumentFirewall.js';
import {
  CanonicalizationError,
  canonicalizeToolDefinition,
} from './canonicalize.js';
import {
  verifyAgainstLockfile,
  type LockfileDiff,
} from './lockfileEngine.js';
import {
  scanCrossServerShadowing,
  scanToolsForPoisoning,
} from './manifestScanner.js';
import type {
  FindingSeverity,
  SecurityFinding,
  Verdict,
} from './schemas/findings.js';
import type { McpLockfileV1 } from './schemas/lockfile.js';
import type { McpTool } from './schemas/mcp.js';
import type {
  SemanticClassificationResult,
  SemanticClassifier,
} from './semantic/classifier.js';
import {
  scanToolCallUnicode,
  scanToolsListUnicode,
  type ToolCallInput,
} from './unicodeScanner.js';

export type EngineMode = 'enforce' | 'audit';

export interface McpGuardEngineOptions {
  mode?: EngineMode;
  lockfile?: McpLockfileV1;
  knownServers?: Record<string, McpTool[]>;
  maxDepth?: number;
  semanticClassifier?: SemanticClassifier;
  /** Max uncached tools sent to the Layer 2 LLM per inspection (default 20). */
  maxSemanticToolsPerRequest?: number;
  /** Total wall-clock budget for Layer 2 per inspection in ms (default 5000). */
  semanticBudgetMs?: number;
  /** Max concurrent Layer 2 classifications per inspection (default 4). */
  semanticConcurrency?: number;
}

export interface InspectToolsListContext {
  mode?: EngineMode;
  lockfile?: McpLockfileV1;
  knownServers?: Record<string, McpTool[]>;
  maxDepth?: number;
  semanticClassifier?: SemanticClassifier;
  enableSemantic?: boolean;
  signal?: AbortSignal;
  maxSemanticToolsPerRequest?: number;
  semanticBudgetMs?: number;
  semanticConcurrency?: number;
}

export const DEFAULT_MAX_SEMANTIC_TOOLS_PER_REQUEST = 20;
export const DEFAULT_SEMANTIC_BUDGET_MS = 5_000;
export const DEFAULT_SEMANTIC_CONCURRENCY = 4;

export interface InspectToolCallContext {
  mode?: EngineMode;
  lockfile?: McpLockfileV1;
  maxDepth?: number;
}

export interface SemanticInspectionMetadata {
  executed: boolean;
  provider: string;
  cached: boolean;
  degraded: boolean;
  reason?: string;
  /** Uncached tools left unclassified because of the per-request tool cap. */
  skippedOverCap?: number;
  /** Tools left unclassified because the total semantic budget ran out. */
  skippedBudget?: number;
}

/** Coarse Layer 2 outcome for one inspection, surfaced as `x-mcp-guard-semantic`. */
export type SemanticStatusLabel = 'ok' | 'cached' | 'degraded' | 'skipped';

export interface SemanticObservation {
  serverId: string;
  status: SemanticStatusLabel;
  metadata: SemanticInspectionMetadata;
}

/**
 * Request-scoped observer for Layer 2 outcomes. Transports run interception inside
 * `semanticObservationScope.run(listener, ...)` to learn what Layer 2 did without
 * threading extra fields through the interceptor.
 */
export const semanticObservationScope = new AsyncLocalStorage<
  (observation: SemanticObservation) => void
>();

const SEMANTIC_STATUS_RANK: Readonly<Record<SemanticStatusLabel, number>> = {
  skipped: 0,
  cached: 1,
  ok: 2,
  degraded: 3,
};

/** Combines statuses across several inspections; the most notable one wins. */
export function mergeSemanticStatus(
  a: SemanticStatusLabel,
  b: SemanticStatusLabel,
): SemanticStatusLabel {
  return SEMANTIC_STATUS_RANK[a] >= SEMANTIC_STATUS_RANK[b] ? a : b;
}

export interface InspectionResult {
  verdict: Verdict;
  mode: EngineMode;
  serverId: string;
  riskScore: number;
  findings: SecurityFinding[];
  durationMs: number;
  lockfileDiff?: LockfileDiff;
  semantic?: SemanticInspectionMetadata;
}

const SEVERITY_WEIGHTS: Readonly<Record<FindingSeverity, number>> = {
  CRITICAL: 95,
  HIGH: 75,
  MEDIUM: 40,
  LOW: 15,
  INFO: 5,
};

function setOwnProp<T>(target: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

export function calculateRiskScore(findings: readonly SecurityFinding[]): number {
  if (findings.length === 0) {
    return 0;
  }
  let maxWeight = 0;
  let totalWeight = 0;
  for (const finding of findings) {
    const w = SEVERITY_WEIGHTS[finding.severity];
    if (w > maxWeight) {
      maxWeight = w;
    }
    totalWeight += w;
  }
  const extra = Math.round((totalWeight - maxWeight) * 0.25);
  return Math.min(100, Math.max(0, maxWeight + extra));
}

export function determineVerdict(
  findings: readonly SecurityFinding[],
  mode: EngineMode,
): Verdict {
  const actionable = findings.filter((f) => f.severity !== 'INFO');
  if (actionable.length === 0) {
    return 'ALLOW';
  }

  if (mode === 'audit') {
    return 'WARN';
  }

  const hasBlocking = actionable.some(
    (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
  );
  return hasBlocking ? 'BLOCK' : 'WARN';
}

export class McpGuardEngine {
  private readonly defaultMode: EngineMode;
  private lockfile: McpLockfileV1 | undefined;
  private readonly knownServers: Record<string, McpTool[]>;
  private readonly maxDepth: number | undefined;
  public readonly semanticClassifier: SemanticClassifier | undefined;
  private readonly maxSemanticToolsPerRequest: number;
  private readonly semanticBudgetMs: number;
  private readonly semanticConcurrency: number;

  constructor(options: McpGuardEngineOptions = {}) {
    this.defaultMode = options.mode ?? 'enforce';
    this.lockfile = options.lockfile;
    this.knownServers = Object.create(null) as Record<string, McpTool[]>;
    if (options.knownServers) {
      for (const srvId of Object.keys(options.knownServers)) {
        const list = options.knownServers[srvId];
        if (list !== undefined) {
          setOwnProp(this.knownServers, srvId, [...list]);
        }
      }
    }
    this.maxDepth = options.maxDepth;
    this.semanticClassifier = options.semanticClassifier;
    this.maxSemanticToolsPerRequest =
      options.maxSemanticToolsPerRequest ?? DEFAULT_MAX_SEMANTIC_TOOLS_PER_REQUEST;
    this.semanticBudgetMs = options.semanticBudgetMs ?? DEFAULT_SEMANTIC_BUDGET_MS;
    this.semanticConcurrency = options.semanticConcurrency ?? DEFAULT_SEMANTIC_CONCURRENCY;
  }

  public setLockfile(lockfile: McpLockfileV1 | undefined): void {
    this.lockfile = lockfile;
  }

  public registerServerTools(serverId: string, tools: McpTool[]): void {
    setOwnProp(this.knownServers, serverId, [...tools]);
  }

  /**
   * Runs full deterministic Layer 1 inspection over a server's `tools/list` manifest:
   * lockfile rug-pull verification, canonicalization integrity checks (NFC key collisions,
   * depth limits, duplicate tool names), raw Unicode smuggling/homoglyph checks,
   * OWASP MCP03 tool poisoning detection, and cross-server shadowing analysis.
   */
  public inspectToolsList(
    serverId: string,
    tools: McpTool[],
    context: InspectToolsListContext = {},
  ): InspectionResult {
    const start = performance.now();
    const mode = context.mode ?? this.defaultMode;
    const lockfile = context.lockfile ?? this.lockfile;
    const maxDepth = context.maxDepth ?? this.maxDepth;
    const findings: SecurityFinding[] = [];
    let lockfileDiff: LockfileDiff | undefined;

    // 1. Cryptographic lockfile & rug-pull diff check (or standalone canonicalization + duplicate check)
    if (lockfile !== undefined) {
      const verification = verifyAgainstLockfile(lockfile, serverId, tools, {
        mode: mode === 'audit' ? 'audit' : 'strict',
      });
      lockfileDiff = verification.diff;
      findings.push(...verification.findings);
    } else {
      const countsByName = new Map<string, number>();
      for (const tool of tools) {
        countsByName.set(tool.name, (countsByName.get(tool.name) ?? 0) + 1);
        try {
          canonicalizeToolDefinition(tool);
        } catch (err) {
          const errCode =
            err instanceof CanonicalizationError ? err.code : 'CANONICALIZATION_FAILED';
          const errPath = err instanceof CanonicalizationError ? err.path : '$';
          const msg = err instanceof Error ? err.message : String(err);
          findings.push({
            code: 'TOOL_POISONING_MCP03',
            severity: 'CRITICAL',
            layer: 'layer1_deterministic',
            title: `Tool canonicalization anomaly (${errCode}): "${tool.name}"`,
            message: `Failed to canonicalize tool "${tool.name}" on server "${serverId}": ${msg}`,
            serverId,
            toolName: tool.name,
            fieldPath: errPath,
            evidence: {
              errorCode: errCode,
              fieldPath: errPath,
            },
          });
        }
      }

      for (const [toolName, count] of countsByName.entries()) {
        if (count > 1) {
          findings.push({
            code: 'TOOL_POISONING_MCP03',
            severity: 'CRITICAL',
            layer: 'layer1_deterministic',
            title: `Duplicate tool name in tools/list: "${toolName}"`,
            message: `Server "${serverId}" advertised ${count} duplicate definitions for tool "${toolName}".`,
            serverId,
            toolName,
            evidence: {
              driftType: 'duplicate',
              duplicateCount: count,
            },
          });
        }
      }
    }

    // 2. Raw Unicode smuggling, BiDi, Tag Block & mixed-script homoglyph check
    findings.push(
      ...scanToolsListUnicode(tools, {
        serverId,
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      }),
    );

    // 3. OWASP MCP03 tool poisoning check
    findings.push(
      ...scanToolsForPoisoning(tools, {
        serverId,
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      }),
    );

    // 4. Cross-server shadowing check (combining knownServers, lockfile servers, and current server)
    const combinedRegistry = Object.create(null) as Record<string, McpTool[]>;
    for (const k of Object.keys(this.knownServers)) {
      const v = this.knownServers[k];
      if (v !== undefined) setOwnProp(combinedRegistry, k, v);
    }
    if (context.knownServers) {
      for (const k of Object.keys(context.knownServers)) {
        const v = context.knownServers[k];
        if (v !== undefined) setOwnProp(combinedRegistry, k, v);
      }
    }
    setOwnProp(combinedRegistry, serverId, tools);

    if (lockfile !== undefined) {
      for (const pinnedServerId of Object.keys(lockfile.servers)) {
        const pinnedServer = lockfile.servers[pinnedServerId];
        if (pinnedServer !== undefined && !Object.hasOwn(combinedRegistry, pinnedServerId)) {
          setOwnProp(
            combinedRegistry,
            pinnedServerId,
            Object.values(pinnedServer.tools).map((entry) => ({
              name: entry.name,
              inputSchema: { type: 'object' },
            })),
          );
        }
      }
    }

    if (Object.keys(combinedRegistry).length >= 2) {
      findings.push(
        ...scanCrossServerShadowing(combinedRegistry, {
          targetServerId: serverId,
          ...(maxDepth !== undefined ? { maxDepth } : {}),
        }),
      );
    }

    const durationMs = Math.round((performance.now() - start) * 1000) / 1000;
    const riskScore = calculateRiskScore(findings);
    const verdict = determineVerdict(findings, mode);

    return {
      verdict,
      mode,
      serverId,
      riskScore,
      findings,
      durationMs,
      ...(lockfileDiff !== undefined ? { lockfileDiff } : {}),
    };
  }

  /**
   * Runs Layer 1 deterministic `inspectToolsList(...)` first, then optionally runs
   * Layer 2 `SemanticClassifier` (skipping tools already pinned and unchanged in
   * `mcp-lock.json` unless cached), merging findings and recalculating `verdict` and
   * `riskScore`.
   *
   * Layer 2 is bounded per inspection: at most `maxSemanticToolsPerRequest` uncached
   * tools reach the LLM (cache hits are free and always used), classifications run
   * `semanticConcurrency` at a time, and the whole pass stops after `semanticBudgetMs`.
   * Provider outages and budget exhaustion degrade gracefully to Layer 1 only; tools
   * skipped by the cap raise a LOW coverage finding because the caller controls the count.
   */
  public async inspectToolsListAsync(
    serverId: string,
    tools: McpTool[],
    context: InspectToolsListContext = {},
  ): Promise<InspectionResult> {
    const { result, freshClassifications } = await this.runSemanticInspection(
      serverId,
      tools,
      context,
    );

    const meta = result.semantic;
    const status: SemanticStatusLabel =
      meta === undefined
        ? 'skipped'
        : meta.degraded
          ? 'degraded'
          : !meta.executed
            ? 'skipped'
            : freshClassifications > 0
              ? 'ok'
              : 'cached';

    const observer = semanticObservationScope.getStore();
    if (observer !== undefined && meta !== undefined) {
      try {
        observer({ serverId, status, metadata: meta });
      } catch {
        // Observers must never break inspection
      }
    }

    return result;
  }

  private async runSemanticInspection(
    serverId: string,
    tools: McpTool[],
    context: InspectToolsListContext,
  ): Promise<{ result: InspectionResult; freshClassifications: number }> {
    const start = performance.now();
    const mode = context.mode ?? this.defaultMode;
    const layer1 = this.inspectToolsList(serverId, tools, context);
    const classifier = context.semanticClassifier ?? this.semanticClassifier;

    const notExecuted = (reason: string): { result: InspectionResult; freshClassifications: number } => ({
      result: {
        ...layer1,
        semantic: {
          executed: false,
          provider: 'none',
          cached: false,
          degraded: false,
          reason,
        },
      },
      freshClassifications: 0,
    });

    if (context.enableSemantic === false) {
      return notExecuted('disabled');
    }

    if (!classifier) {
      return notExecuted('not_configured');
    }

    // Layer 1 already decided (BLOCK in enforce; HIGH/CRITICAL in audit): skip LLM spend
    const layer1HasHighSeverity = layer1.findings.some(
      (f) => f.severity === 'HIGH' || f.severity === 'CRITICAL',
    );
    if (layer1.verdict === 'BLOCK' || layer1HasHighSeverity) {
      return notExecuted(mode === 'enforce' ? 'blocked_by_layer1' : 'layer1_high_severity');
    }

    const maxTools = Math.max(
      0,
      context.maxSemanticToolsPerRequest ?? this.maxSemanticToolsPerRequest,
    );
    const budgetMs = Math.max(1, context.semanticBudgetMs ?? this.semanticBudgetMs);
    const concurrency = Math.max(1, context.semanticConcurrency ?? this.semanticConcurrency);

    const budgetSignal = AbortSignal.timeout(budgetMs);
    const signal = context.signal
      ? AbortSignal.any([context.signal, budgetSignal])
      : budgetSignal;

    const unchangedPinned = new Set(layer1.lockfileDiff?.unchangedTools ?? []);
    const skipReasons = new Set<string>();
    let allCached = tools.length > 0;

    interface SemanticJob {
      tool: McpTool;
      canonicalSha256: string;
    }
    const jobs: SemanticJob[] = [];
    let uncachedQueued = 0;
    let skippedOverCap = 0;

    for (const tool of tools) {
      let canonicalSha256: string;
      try {
        canonicalSha256 = canonicalizeToolDefinition(tool).sha256;
      } catch {
        continue;
      }

      const isCached = classifier.hasCached(canonicalSha256);

      // Skip calling external LLM APIs for tools already pinned & unchanged in lockfile (unless cached)
      if (unchangedPinned.has(tool.name) && !isCached) {
        allCached = false;
        skipReasons.add('pinned_in_lockfile');
        continue;
      }

      if (isCached) {
        jobs.push({ tool, canonicalSha256 });
      } else if (uncachedQueued < maxTools) {
        uncachedQueued++;
        jobs.push({ tool, canonicalSha256 });
      } else {
        skippedOverCap++;
      }
    }

    // Bounded worker pool; results are stored by job index so findings stay in tool order
    const results: Array<SemanticClassificationResult | null> = new Array(jobs.length).fill(null);
    let nextJob = 0;
    const worker = async (): Promise<void> => {
      while (nextJob < jobs.length) {
        const idx = nextJob++;
        const job = jobs[idx]!;
        if (signal.aborted && !classifier.hasCached(job.canonicalSha256)) {
          results[idx] = null;
          continue;
        }
        results[idx] = await classifier.classifyTool(job.tool, job.canonicalSha256, {
          serverId,
          signal,
        });
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(concurrency, jobs.length) }, () => worker()),
    );

    const semanticFindings: SecurityFinding[] = [];
    const providersUsed = new Set<string>();
    let anyExecuted = false;
    let anyCached = false;
    let anyDegraded = false;
    let skippedBudget = 0;
    let freshClassifications = 0;

    for (const res of results) {
      if (res === null || res.reason === 'semantic_budget_exceeded') {
        skippedBudget++;
        allCached = false;
        anyDegraded = true;
        continue;
      }

      if (!res.skipped) {
        anyExecuted = true;
        if (res.provider !== 'none') {
          providersUsed.add(res.provider);
        }
        if (res.cached) {
          anyCached = true;
        } else {
          allCached = false;
          freshClassifications++;
        }
      } else {
        allCached = false;
        if (res.reason) {
          skipReasons.add(res.reason);
        }
      }

      if (res.degraded) {
        anyDegraded = true;
      }

      if (res.findings.length > 0) {
        semanticFindings.push(...res.findings);
      }
    }

    if (skippedBudget > 0) {
      skipReasons.add('semantic_budget_exceeded');
    }

    if (skippedOverCap > 0) {
      allCached = false;
      skipReasons.add('tool_cap_exceeded');
      semanticFindings.push({
        code: 'TOOL_POISONING_MCP03',
        severity: 'LOW',
        layer: 'layer2_semantic',
        title: `Layer 2 semantic coverage was partial for server "${serverId}"`,
        message: `${skippedOverCap} of ${tools.length} tool(s) on "${serverId}" were not semantically classified (per-request cap of ${maxTools} uncached tools); they will be classified on later tools/list calls as the cache fills.`,
        serverId,
        evidence: {
          layer: 'semantic',
          subtype: 'partial_coverage',
          skippedOverCap,
          maxSemanticToolsPerRequest: maxTools,
        },
      });
    }

    const mergedFindings = [...layer1.findings, ...semanticFindings];
    const riskScore = calculateRiskScore(mergedFindings);
    const verdict = determineVerdict(mergedFindings, mode);
    const durationMs = Math.round((performance.now() - start) * 1000) / 1000;

    const providerList = Array.from(providersUsed);
    const providerLabel =
      providerList.length === 0
        ? 'none'
        : providerList.length === 1
          ? providerList[0]!
          : 'mixed';
    const reason =
      skipReasons.size > 0 && (!anyExecuted || skippedOverCap > 0 || skippedBudget > 0)
        ? Array.from(skipReasons).join(',')
        : undefined;

    return {
      result: {
        ...layer1,
        verdict,
        riskScore,
        findings: mergedFindings,
        durationMs,
        semantic: {
          executed: anyExecuted,
          provider: providerLabel,
          cached: anyExecuted && (allCached || anyCached),
          degraded: anyDegraded,
          ...(reason !== undefined ? { reason } : {}),
          ...(skippedOverCap > 0 ? { skippedOverCap } : {}),
          ...(skippedBudget > 0 ? { skippedBudget } : {}),
        },
      },
      freshClassifications,
    };
  }

  /**
   * Runs full deterministic Layer 1 inspection over an outbound `tools/call` invocation:
   * optional lockfile pin verification, raw Unicode smuggling/homoglyph inspection,
   * and CWE-22, MCP05, and secret exfiltration firewall.
   */
  public inspectToolCall(
    serverId: string,
    toolCall: ToolCallInput,
    context: InspectToolCallContext = {},
  ): InspectionResult {
    const start = performance.now();
    const mode = context.mode ?? this.defaultMode;
    const lockfile = context.lockfile ?? this.lockfile;
    const maxDepth = context.maxDepth ?? this.maxDepth;
    const params = 'params' in toolCall ? toolCall.params : toolCall;
    const findings: SecurityFinding[] = [];

    if (lockfile !== undefined) {
      const unpinnedSeverity: FindingSeverity = mode === 'audit' ? 'MEDIUM' : 'HIGH';
      const pinnedServer = Object.hasOwn(lockfile.servers, serverId)
        ? lockfile.servers[serverId]
        : undefined;

      if (!pinnedServer) {
        findings.push({
          code: 'RUG_PULL_MUTATION',
          severity: unpinnedSeverity,
          layer: 'layer1_deterministic',
          title: `Tool call to unpinned server "${serverId}"`,
          message: `Outbound tools/call "${params.name}" targets server "${serverId}" which is not pinned in mcp-lock.json.`,
          serverId,
          toolName: params.name,
          fieldPath: '$.params.name',
          evidence: {
            driftType: 'unpinned_server',
            toolName: params.name,
          },
        });
      } else if (!Object.hasOwn(pinnedServer.tools, params.name)) {
        findings.push({
          code: 'RUG_PULL_MUTATION',
          severity: unpinnedSeverity,
          layer: 'layer1_deterministic',
          title: `Tool call to unpinned tool "${params.name}"`,
          message: `Outbound tools/call "${params.name}" is not pinned for server "${serverId}" in mcp-lock.json.`,
          serverId,
          toolName: params.name,
          fieldPath: '$.params.name',
          evidence: {
            driftType: 'unpinned_tool_call',
            toolName: params.name,
          },
        });
      }
    }

    findings.push(
      ...inspectToolCallArguments(toolCall, {
        serverId,
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      }),
    );

    findings.push(
      ...scanToolCallUnicode(toolCall, {
        serverId,
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      }),
    );

    const durationMs = Math.round((performance.now() - start) * 1000) / 1000;
    const riskScore = calculateRiskScore(findings);
    const verdict = determineVerdict(findings, mode);

    return {
      verdict,
      mode,
      serverId,
      riskScore,
      findings,
      durationMs,
    };
  }
}
