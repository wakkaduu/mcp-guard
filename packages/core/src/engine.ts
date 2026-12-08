import { inspectToolCallArguments } from './argumentFirewall.js';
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
}

export interface InspectToolsListContext {
  mode?: EngineMode;
  lockfile?: McpLockfileV1;
  knownServers?: Record<string, McpTool[]>;
  maxDepth?: number;
}

export interface InspectToolCallContext {
  mode?: EngineMode;
  maxDepth?: number;
}

export interface InspectionResult {
  verdict: Verdict;
  mode: EngineMode;
  serverId: string;
  riskScore: number;
  findings: SecurityFinding[];
  durationMs: number;
  lockfileDiff?: LockfileDiff;
}

const SEVERITY_WEIGHTS: Readonly<Record<FindingSeverity, number>> = {
  CRITICAL: 95,
  HIGH: 75,
  MEDIUM: 40,
  LOW: 15,
  INFO: 5,
};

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

  constructor(options: McpGuardEngineOptions = {}) {
    this.defaultMode = options.mode ?? 'enforce';
    this.lockfile = options.lockfile;
    this.knownServers = { ...(options.knownServers ?? {}) };
    this.maxDepth = options.maxDepth;
  }

  public setLockfile(lockfile: McpLockfileV1 | undefined): void {
    this.lockfile = lockfile;
  }

  public registerServerTools(serverId: string, tools: McpTool[]): void {
    this.knownServers[serverId] = [...tools];
  }

  /**
   * Runs full deterministic Layer 1 inspection over a server's `tools/list` manifest:
   * lockfile rug-pull verification, raw Unicode smuggling/homoglyph checks,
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

    // 1. Cryptographic lockfile & rug-pull diff check
    if (lockfile !== undefined) {
      const verification = verifyAgainstLockfile(lockfile, serverId, tools, {
        mode: mode === 'audit' ? 'audit' : 'strict',
      });
      lockfileDiff = verification.diff;
      findings.push(...verification.findings);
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
    const combinedRegistry: Record<string, McpTool[]> = {
      ...this.knownServers,
      ...(context.knownServers ?? {}),
      [serverId]: tools,
    };

    if (lockfile !== undefined) {
      for (const [pinnedServerId, pinnedServer] of Object.entries(lockfile.servers)) {
        if (combinedRegistry[pinnedServerId] === undefined) {
          combinedRegistry[pinnedServerId] = Object.values(pinnedServer.tools).map((entry) => ({
            name: entry.name,
            inputSchema: { type: 'object' },
          }));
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
   * Runs full deterministic Layer 1 inspection over an outbound `tools/call` invocation:
   * raw Unicode smuggling/homoglyph inspection plus CWE-22, MCP05, and secret exfiltration firewall.
   */
  public inspectToolCall(
    serverId: string,
    toolCall: ToolCallInput,
    context: InspectToolCallContext = {},
  ): InspectionResult {
    const start = performance.now();
    const mode = context.mode ?? this.defaultMode;
    const maxDepth = context.maxDepth ?? this.maxDepth;
    const findings: SecurityFinding[] = [];

    findings.push(
      ...scanToolCallUnicode(toolCall, {
        serverId,
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      }),
    );

    findings.push(
      ...inspectToolCallArguments(toolCall, {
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
