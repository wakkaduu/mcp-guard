import { createHash } from 'node:crypto';
import {
  CanonicalizationError,
  canonicalizeToolDefinition,
  type CanonicalizationResult,
  type HiddenCharMatch,
} from './canonicalize.js';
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
  maxDepth?: number;
}

export type LockfileVerifyMode = 'strict' | 'enforce' | 'audit';

export interface VerifyLockfileOptions {
  mode?: LockfileVerifyMode;
  maxDepth?: number;
}

export type MutatedField =
  | 'description'
  | 'inputSchema'
  | 'annotations'
  | 'title'
  | 'outputSchema'
  | '_meta'
  | 'extensions'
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
  duplicateTools?: string[];
}

export interface LockfileVerificationResult {
  ok: boolean;
  diff: LockfileDiff;
  findings: SecurityFinding[];
}

function setOwnProp<T>(target: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * Computes a deterministic SHA-256 hash over a server's sorted map of toolName -> toolSha256.
 * Uses null-prototype object + Object.defineProperty to remain immune to `__proto__` keys.
 */
export function computeServerManifestHash(toolSha256ByName: Record<string, string>): string {
  const sortedNames = Object.keys(toolSha256ByName).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalMap = Object.create(null) as Record<string, string>;
  for (const name of sortedNames) {
    if (Object.hasOwn(toolSha256ByName, name)) {
      const hash = toolSha256ByName[name];
      if (hash !== undefined) {
        setOwnProp(canonicalMap, name, hash);
      }
    }
  }
  return createHash('sha256').update(JSON.stringify(canonicalMap), 'utf8').digest('hex');
}

/**
 * Generates a schema-validated `mcp-lock.json` v1 pinning canonical SHA-256 digests
 * for each tool plus a deterministic combined server manifest hash.
 * Rejects duplicate tool names with `CanonicalizationError('DUPLICATE_TOOL_NAME')`.
 */
export function createLockfile(
  serverId: string,
  tools: McpTool[],
  options: CreateLockfileOptions = {},
): McpLockfileV1 {
  if (!serverId || serverId.trim().length === 0) {
    throw new Error('serverId must be a non-empty string');
  }

  const seenNames = new Set<string>();
  for (const tool of tools) {
    if (seenNames.has(tool.name)) {
      throw new CanonicalizationError(
        'DUPLICATE_TOOL_NAME',
        `Duplicate tool name "${tool.name}" in tools/list for server "${serverId}"`,
        '$.tools',
      );
    }
    seenNames.add(tool.name);
  }

  const nowIso = new Date().toISOString();
  const generatedAt = options.generatedAt ?? nowIso;
  const approvedAt = options.approvedAt ?? generatedAt;

  const sortedTools = [...tools].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  );

  const lockedTools = Object.create(null) as Record<string, LockedToolEntry>;
  const toolHashes = Object.create(null) as Record<string, string>;

  for (const tool of sortedTools) {
    const canonical = canonicalizeToolDefinition(
      tool,
      options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {},
    );
    const hasHidden = canonical.hiddenCharsDetected.length > 0;
    const entry: LockedToolEntry = {
      name: tool.name,
      sha256: canonical.sha256,
      descriptionSha256: canonical.descriptionSha256,
      inputSchemaSha256: canonical.inputSchemaSha256,
      ...(canonical.titleSha256 !== undefined ? { titleSha256: canonical.titleSha256 } : {}),
      ...(canonical.outputSchemaSha256 !== undefined
        ? { outputSchemaSha256: canonical.outputSchemaSha256 }
        : {}),
      ...(canonical.annotationsSha256 !== undefined
        ? { annotationsSha256: canonical.annotationsSha256 }
        : {}),
      ...(canonical.metaSha256 !== undefined ? { metaSha256: canonical.metaSha256 } : {}),
      ...(canonical.extensionsSha256 !== undefined
        ? { extensionsSha256: canonical.extensionsSha256 }
        : {}),
      ...(hasHidden ? { hasHiddenUnicode: true } : {}),
      approvedAt,
    };
    setOwnProp(lockedTools, tool.name, entry);
    setOwnProp(toolHashes, tool.name, canonical.sha256);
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

  const mergedServers = Object.create(null) as Record<string, LockedServerEntry>;
  if (options.existingLockfile?.servers) {
    for (const key of Object.keys(options.existingLockfile.servers)) {
      const existingEntry = options.existingLockfile.servers[key];
      if (existingEntry !== undefined) {
        setOwnProp(mergedServers, key, existingEntry);
      }
    }
  }
  setOwnProp(mergedServers, serverId, serverEntry);

  const sortedServers = Object.create(null) as Record<string, LockedServerEntry>;
  for (const key of Object.keys(mergedServers).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    const entry = mergedServers[key];
    if (entry !== undefined) {
      setOwnProp(sortedServers, key, entry);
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

interface EvaluatedToolCopy {
  index: number;
  tool: McpTool;
  canonical?: CanonicalizationResult;
  error?: Error;
}

/**
 * Verifies live `tools/list` definitions against a pinned `mcp-lock.json` v1 manifest,
 * detecting CVE-2025-54136-style rug-pull mutations, duplicate tool-name shadowing,
 * canonicalization anomalies (NFC key collisions / depth bombs), tampered manifestSha256
 * headers, and unpinned/removed tool drift.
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
  const findings: SecurityFinding[] = [];

  const copiesByName = new Map<string, EvaluatedToolCopy[]>();
  const currentHashes = Object.create(null) as Record<string, string>;
  let hasCanonicalizationFailure = false;

  for (let i = 0; i < currentTools.length; i++) {
    const tool = currentTools[i]!;
    let entry: EvaluatedToolCopy;
    try {
      const canonical = canonicalizeToolDefinition(
        tool,
        options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {},
      );
      entry = { index: i, tool, canonical };
      // For deterministic manifest hash computation when duplicates occur, combine hashes
      if (Object.hasOwn(currentHashes, tool.name)) {
        const combined = createHash('sha256')
          .update(`${currentHashes[tool.name]}:${canonical.sha256}`, 'utf8')
          .digest('hex');
        setOwnProp(currentHashes, tool.name, combined);
      } else {
        setOwnProp(currentHashes, tool.name, canonical.sha256);
      }
    } catch (err) {
      hasCanonicalizationFailure = true;
      const errorObj = err instanceof Error ? err : new Error(String(err));
      entry = { index: i, tool, error: errorObj };
      const errCode = err instanceof CanonicalizationError ? err.code : 'CANONICALIZATION_FAILED';
      const errPath = err instanceof CanonicalizationError ? err.path : '$';
      setOwnProp(currentHashes, tool.name, '0'.repeat(64));

      findings.push({
        code: 'RUG_PULL_MUTATION',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: `Tool canonicalization failed (${errCode}): "${tool.name}"`,
        message: `Failed to canonicalize tool "${tool.name}" on server "${serverId}": ${errorObj.message}`,
        serverId,
        toolName: tool.name,
        fieldPath: errPath,
        evidence: {
          driftType: 'canonicalization_error',
          errorCode: errCode,
          fieldPath: errPath,
        },
      });
    }

    const list = copiesByName.get(tool.name);
    if (list) {
      list.push(entry);
    } else {
      copiesByName.set(tool.name, [entry]);
    }
  }

  const duplicateTools: string[] = [];
  for (const [toolName, copies] of copiesByName.entries()) {
    if (copies.length > 1) {
      duplicateTools.push(toolName);
      findings.push({
        code: 'RUG_PULL_MUTATION',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: `Duplicate tool name in tools/list: "${toolName}"`,
        message: `Server "${serverId}" advertised ${copies.length} duplicate definitions for tool "${toolName}".`,
        serverId,
        toolName,
        evidence: {
          driftType: 'duplicate',
          duplicateCount: copies.length,
        },
      });
    }
  }

  const actualManifestSha256 = computeServerManifestHash(currentHashes);
  const lockedServer = Object.hasOwn(parsedLockfile.servers, serverId)
    ? parsedLockfile.servers[serverId]
    : undefined;

  if (!lockedServer) {
    const addedTools = Array.from(copiesByName.keys()).sort();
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
        ...(duplicateTools.length > 0 ? { duplicateTools } : {}),
      },
      findings,
    };
  }

  const expectedToolHashes = Object.create(null) as Record<string, string>;
  for (const toolName of Object.keys(lockedServer.tools)) {
    const entry = lockedServer.tools[toolName];
    if (entry !== undefined) {
      setOwnProp(expectedToolHashes, toolName, entry.sha256);
    }
  }
  const recomputedManifestSha256 = computeServerManifestHash(expectedToolHashes);
  let headerTampered = false;

  if (
    lockedServer.manifestSha256 !== undefined &&
    lockedServer.manifestSha256 !== recomputedManifestSha256
  ) {
    headerTampered = true;
    findings.push({
      code: 'RUG_PULL_MUTATION',
      severity: 'CRITICAL',
      layer: 'layer1_deterministic',
      title: `Tampered lockfile manifestSha256 for server "${serverId}"`,
      message: `Stored manifestSha256 (${lockedServer.manifestSha256}) does not match recomputed digest (${recomputedManifestSha256}) from locked tool entries.`,
      serverId,
      evidence: {
        driftType: 'tampered_lockfile_header',
        storedManifestSha256: lockedServer.manifestSha256,
        recomputedManifestSha256,
      },
    });
  }

  const expectedManifestSha256 = lockedServer.manifestSha256 ?? recomputedManifestSha256;

  const unchangedTools: string[] = [];
  const mutatedTools: ToolMutationDiff[] = [];
  const addedTools: string[] = [];
  const removedTools: string[] = [];

  const allToolNames = Array.from(
    new Set([...Object.keys(lockedServer.tools), ...copiesByName.keys()]),
  ).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const toolName of allToolNames) {
    const pinned = Object.hasOwn(lockedServer.tools, toolName)
      ? lockedServer.tools[toolName]
      : undefined;
    const copies = copiesByName.get(toolName);

    if (pinned && !copies) {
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

    if (!pinned && copies) {
      addedTools.push(toolName);
      for (const copy of copies) {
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
            ...(copy.canonical ? { actualSha256: copy.canonical.sha256 } : {}),
          },
        });
      }
      continue;
    }

    if (pinned && copies) {
      let allCopiesUnchanged = copies.length === 1;

      for (const copy of copies) {
        const currentCanonical = copy.canonical;
        if (!currentCanonical) {
          allCopiesUnchanged = false;
          continue;
        }

        const hasCurrentHidden = currentCanonical.hiddenCharsDetected.length > 0;
        const hadPinnedHidden = Boolean(pinned.hasHiddenUnicode);

        if (currentCanonical.sha256 === pinned.sha256 && hasCurrentHidden === hadPinnedHidden) {
          continue;
        }

        allCopiesUnchanged = false;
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
        if (
          (pinned.titleSha256 !== undefined || currentCanonical.titleSha256 !== undefined) &&
          currentCanonical.titleSha256 !== pinned.titleSha256
        ) {
          changedFields.push('title');
        }
        if (
          (pinned.outputSchemaSha256 !== undefined ||
            currentCanonical.outputSchemaSha256 !== undefined) &&
          currentCanonical.outputSchemaSha256 !== pinned.outputSchemaSha256
        ) {
          changedFields.push('outputSchema');
        }
        if (
          (pinned.metaSha256 !== undefined || currentCanonical.metaSha256 !== undefined) &&
          currentCanonical.metaSha256 !== pinned.metaSha256
        ) {
          changedFields.push('_meta');
        }
        if (
          (pinned.extensionsSha256 !== undefined ||
            currentCanonical.extensionsSha256 !== undefined) &&
          currentCanonical.extensionsSha256 !== pinned.extensionsSha256
        ) {
          changedFields.push('extensions');
        }
        if (hasCurrentHidden || hasCurrentHidden !== hadPinnedHidden) {
          changedFields.push('rawInvisibleCharacters');
        }
        // Fallback when pinning an older lockfile entry that lacked optional sub-digests
        if (changedFields.length === 0) {
          changedFields.push('extensions');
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
          message: `Pinned SHA-256 mismatch for tool "${toolName}" on server "${serverId}". Changed fields: ${changedFields.join(', ')}.`,
          serverId,
          toolName,
          evidence: {
            driftType: 'mutated',
            copyIndex: copy.index,
            expectedSha256: pinned.sha256,
            actualSha256: currentCanonical.sha256,
            changedFields,
            hiddenCharactersDetected: currentCanonical.hiddenCharsDetected,
          },
        });
      }

      if (allCopiesUnchanged) {
        unchangedTools.push(toolName);
      }
    }
  }

  const manifestMatch =
    !headerTampered &&
    !hasCanonicalizationFailure &&
    duplicateTools.length === 0 &&
    expectedManifestSha256 === actualManifestSha256 &&
    mutatedTools.length === 0 &&
    addedTools.length === 0 &&
    removedTools.length === 0;

  const hasBlockingDrift =
    headerTampered ||
    hasCanonicalizationFailure ||
    duplicateTools.length > 0 ||
    mutatedTools.length > 0 ||
    (mode !== 'audit' && addedTools.length > 0);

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
      ...(duplicateTools.length > 0 ? { duplicateTools } : {}),
    },
    findings,
  };
}
