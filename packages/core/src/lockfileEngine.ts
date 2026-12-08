import { createHash } from 'node:crypto';
import { canonicalizeToolDefinition, type HiddenCharMatch } from './canonicalize.js';
import type { FindingSeverity, SecurityFinding } from './schemas/findings.js';
import {
  McpLockfileV1Schema,
  type LockedServerEntry,
  type LockedToolEntry,
  type McpLockfileV1,
} from './schemas/lockfile.js';
import type { McpTool } from './schemas/mcp.js';

export interface CreateLockfileOptions {
  generatedAt?: string;
  approvedAt?: string;
  command?: string;
  args?: string[];
  url?: string;
  existingLockfile?: McpLockfileV1;
}

export type LockfileVerifyMode = 'strict' | 'enforce' | 'audit';

export interface VerifyLockfileOptions {
  mode?: LockfileVerifyMode;
}

export type MutatedField =
  | 'description'
  | 'inputSchema'
  | 'annotations'
  | 'rawInvisibleCharacters';

export interface ToolMutationDiff {
  toolName: string;
  expectedSha256: string;
  actualSha256: string;
  changedFields: MutatedField[];
  hiddenCharactersDetected: HiddenCharMatch[];
}

export interface LockfileDiff {
  serverId: string;
  serverFound: boolean;
  manifestMatch: boolean;
  expectedManifestSha256?: string;
  actualManifestSha256: string;
  unchangedTools: string[];
  mutatedTools: ToolMutationDiff[];
  addedTools: string[];
  removedTools: string[];
}

export interface LockfileVerificationResult {
  ok: boolean;
  diff: LockfileDiff;
  findings: SecurityFinding[];
}

/**
 * Computes a deterministic SHA-256 hash over a server's sorted map of toolName -> toolSha256.
 */
export function computeServerManifestHash(toolSha256ByName: Record<string, string>): string {
  const sortedNames = Object.keys(toolSha256ByName).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalMap: Record<string, string> = {};
  for (const name of sortedNames) {
    const hash = toolSha256ByName[name];
    if (hash !== undefined) {
      canonicalMap[name] = hash;
    }
  }
  return createHash('sha256').update(JSON.stringify(canonicalMap), 'utf8').digest('hex');
}

/**
 * Generates a schema-validated `mcp-lock.json` v1 pinning canonical SHA-256 digests
 * for each tool plus a deterministic combined server manifest hash.
 */
export function createLockfile(
  serverId: string,
  tools: McpTool[],
  options: CreateLockfileOptions = {},
): McpLockfileV1 {
  if (!serverId || serverId.trim().length === 0) {
    throw new Error('serverId must be a non-empty string');
  }

  const nowIso = new Date().toISOString();
  const generatedAt = options.generatedAt ?? nowIso;
  const approvedAt = options.approvedAt ?? generatedAt;

  const sortedTools = [...tools].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );

  const lockedTools: Record<string, LockedToolEntry> = {};
  const toolHashes: Record<string, string> = {};

  for (const tool of sortedTools) {
    const canonical = canonicalizeToolDefinition(tool);
    const hasHidden = canonical.hiddenCharsDetected.length > 0;
    lockedTools[tool.name] = {
      name: tool.name,
      sha256: canonical.sha256,
      descriptionSha256: canonical.descriptionSha256,
      inputSchemaSha256: canonical.inputSchemaSha256,
      ...(canonical.annotationsSha256 !== undefined
        ? { annotationsSha256: canonical.annotationsSha256 }
        : {}),
      ...(hasHidden ? { hasHiddenUnicode: true } : {}),
      approvedAt,
    };
    toolHashes[tool.name] = canonical.sha256;
  }

  const manifestSha256 = computeServerManifestHash(toolHashes);

  const serverEntry: LockedServerEntry = {
    serverId,
    manifestSha256,
    ...(options.command !== undefined ? { command: options.command } : {}),
    ...(options.args !== undefined ? { args: options.args } : {}),
    ...(options.url !== undefined ? { url: options.url } : {}),
    tools: lockedTools,
  };

  const mergedServers: Record<string, LockedServerEntry> = {
    ...(options.existingLockfile?.servers ?? {}),
    [serverId]: serverEntry,
  };

  const sortedServers: Record<string, LockedServerEntry> = {};
  for (const key of Object.keys(mergedServers).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    const entry = mergedServers[key];
    if (entry !== undefined) {
      sortedServers[key] = entry;
    }
  }

  const lockfile: McpLockfileV1 = {
    lockfileVersion: 1,
    generatedAt,
    canonicalization: 'rfc8785-sorted-nfc-v1',
    servers: sortedServers,
  };

  return McpLockfileV1Schema.parse(lockfile);
}

/**
 * Verifies live `tools/list` definitions against a pinned `mcp-lock.json` v1 manifest,
 * detecting CVE-2025-54136-style rug-pull mutations and unpinned/removed tool drift.
 */
export function verifyAgainstLockfile(
  lockfile: McpLockfileV1,
  serverId: string,
  currentTools: McpTool[],
  options: VerifyLockfileOptions = {},
): LockfileVerificationResult {
  const parsedLockfile = McpLockfileV1Schema.parse(lockfile);
  const mode: LockfileVerifyMode = options.mode ?? 'strict';
  const unpinnedSeverity: FindingSeverity = mode === 'audit' ? 'MEDIUM' : 'HIGH';

  const currentByName = new Map<string, McpTool>();
  const currentHashes: Record<string, string> = {};
  const currentCanonicals = new Map<string, ReturnType<typeof canonicalizeToolDefinition>>();

  for (const tool of currentTools) {
    const canonical = canonicalizeToolDefinition(tool);
    currentByName.set(tool.name, tool);
    currentCanonicals.set(tool.name, canonical);
    currentHashes[tool.name] = canonical.sha256;
  }

  const actualManifestSha256 = computeServerManifestHash(currentHashes);
  const lockedServer = parsedLockfile.servers[serverId];
  const findings: SecurityFinding[] = [];

  if (!lockedServer) {
    const addedTools = Array.from(currentByName.keys()).sort();
    findings.push({
      code: 'RUG_PULL_MUTATION',
      severity: unpinnedSeverity,
      layer: 'layer1_deterministic',
      title: `Unpinned MCP server "${serverId}"`,
      message: `Server "${serverId}" is not present in mcp-lock.json (${addedTools.length} unpinned tool(s) exposed).`,
      serverId,
      evidence: {
        driftType: 'unpinned_server',
        addedTools,
        actualManifestSha256,
      },
    });

    return {
      ok: false,
      diff: {
        serverId,
        serverFound: false,
        manifestMatch: false,
        actualManifestSha256,
        unchangedTools: [],
        mutatedTools: [],
        addedTools,
        removedTools: [],
      },
      findings,
    };
  }

  const expectedToolHashes: Record<string, string> = {};
  for (const [toolName, entry] of Object.entries(lockedServer.tools)) {
    expectedToolHashes[toolName] = entry.sha256;
  }
  const expectedManifestSha256 =
    lockedServer.manifestSha256 ?? computeServerManifestHash(expectedToolHashes);

  const unchangedTools: string[] = [];
  const mutatedTools: ToolMutationDiff[] = [];
  const addedTools: string[] = [];
  const removedTools: string[] = [];

  const allToolNames = Array.from(
    new Set([...Object.keys(lockedServer.tools), ...currentByName.keys()]),
  ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const toolName of allToolNames) {
    const pinned = lockedServer.tools[toolName];
    const currentCanonical = currentCanonicals.get(toolName);

    if (pinned && !currentCanonical) {
      removedTools.push(toolName);
      findings.push({
        code: 'RUG_PULL_MUTATION',
        severity: 'LOW',
        layer: 'layer1_deterministic',
        title: `Pinned tool removed: "${toolName}"`,
        message: `Tool "${toolName}" pinned in mcp-lock.json for server "${serverId}" is no longer advertised.`,
        serverId,
        toolName,
        evidence: {
          driftType: 'removed',
          expectedSha256: pinned.sha256,
        },
      });
      continue;
    }

    if (!pinned && currentCanonical) {
      addedTools.push(toolName);
      findings.push({
        code: 'RUG_PULL_MUTATION',
        severity: unpinnedSeverity,
        layer: 'layer1_deterministic',
        title: `Unpinned tool added: "${toolName}"`,
        message: `Tool "${toolName}" on server "${serverId}" is not pinned in mcp-lock.json.`,
        serverId,
        toolName,
        evidence: {
          driftType: 'added',
          actualSha256: currentCanonical.sha256,
        },
      });
      continue;
    }

    if (pinned && currentCanonical) {
      const hasCurrentHidden = currentCanonical.hiddenCharsDetected.length > 0;
      const hadPinnedHidden = Boolean(pinned.hasHiddenUnicode);

      if (
        currentCanonical.sha256 === pinned.sha256 &&
        hasCurrentHidden === hadPinnedHidden
      ) {
        unchangedTools.push(toolName);
        continue;
      }

      const changedFields: MutatedField[] = [];
      if (currentCanonical.descriptionSha256 !== pinned.descriptionSha256) {
        changedFields.push('description');
      }
      if (currentCanonical.inputSchemaSha256 !== pinned.inputSchemaSha256) {
        changedFields.push('inputSchema');
      }
      if (currentCanonical.annotationsSha256 !== pinned.annotationsSha256) {
        changedFields.push('annotations');
      }
      if (hasCurrentHidden || hasCurrentHidden !== hadPinnedHidden) {
        changedFields.push('rawInvisibleCharacters');
      }

      const mutationDiff: ToolMutationDiff = {
        toolName,
        expectedSha256: pinned.sha256,
        actualSha256: currentCanonical.sha256,
        changedFields,
        hiddenCharactersDetected: currentCanonical.hiddenCharsDetected,
      };
      mutatedTools.push(mutationDiff);

      findings.push({
        code: 'RUG_PULL_MUTATION',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: `Rug-pull tool mutation detected: "${toolName}"`,
        message: `Pinned SHA-256 mismatch for tool "${toolName}" on server "${serverId}". Changed fields: ${changedFields.join(', ') || 'manifest'}.`,
        serverId,
        toolName,
        evidence: {
          driftType: 'mutated',
          expectedSha256: pinned.sha256,
          actualSha256: currentCanonical.sha256,
          changedFields,
          hiddenCharactersDetected: currentCanonical.hiddenCharsDetected,
        },
      });
    }
  }

  const manifestMatch =
    expectedManifestSha256 === actualManifestSha256 &&
    mutatedTools.length === 0 &&
    addedTools.length === 0 &&
    removedTools.length === 0;

  const hasBlockingDrift =
    mutatedTools.length > 0 || (mode !== 'audit' && addedTools.length > 0);

  return {
    ok: !hasBlockingDrift,
    diff: {
      serverId,
      serverFound: true,
      manifestMatch,
      expectedManifestSha256,
      actualManifestSha256,
      unchangedTools,
      mutatedTools,
      addedTools,
      removedTools,
    },
    findings,
  };
}
