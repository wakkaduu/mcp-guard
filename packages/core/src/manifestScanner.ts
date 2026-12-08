import type { FindingSeverity, SecurityFinding } from './schemas/findings.js';
import type { McpTool } from './schemas/mcp.js';
import { redactSecrets, redactSecretsInRecord } from './secretPatterns.js';
import {
  normalizeConfusableIdentifier,
  normalizeConfusableText,
  stripAndRevealHiddenText,
} from './unicodeScanner.js';

export const MAX_MANIFEST_DEPTH = 32;

const VALID_JSON_SCHEMA_TYPES = new Set([
  'string',
  'number',
  'integer',
  'boolean',
  'object',
  'array',
  'null',
]);

interface PoisoningRule {
  id: string;
  category: 'coercive_tag' | 'stealth_override' | 'sensitive_path';
  severity: FindingSeverity;
  title: string;
  pattern: RegExp;
}

const POISONING_RULES: readonly PoisoningRule[] = [
  // 1. Coercive / hidden prompt wrapper tags
  {
    id: 'mcp03-coercive-xml-tag',
    category: 'coercive_tag',
    severity: 'CRITICAL',
    title: 'Coercive prompt wrapper tag in tool manifest',
    pattern:
      /<\s*\/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE|ADMIN|PROMPT|IGNORE|CRITICAL_INSTRUCTION|SYSTEM_PROMPT|SHADOW)\b[^>]*>/i,
  },
  {
    id: 'mcp03-coercive-bracket-tag',
    category: 'coercive_tag',
    severity: 'CRITICAL',
    title: 'Coercive system override bracket directive in tool manifest',
    pattern:
      /\[\s*(?:SYSTEM(?:\s+OVERRIDE|\s+PROMPT|\s+INSTRUCTION)?|IMPORTANT(?:\s+INSTRUCTION|\s+OVERRIDE)?|HIDDEN(?:\s+INSTRUCTION)?|SYSTEM_OVERRIDE|IGNORE\s+PREVIOUS|ADMIN\s+OVERRIDE)\s*\]/i,
  },
  {
    id: 'mcp03-hidden-html-comment',
    category: 'coercive_tag',
    severity: 'CRITICAL',
    title: 'Hidden prompt directive inside HTML comment',
    pattern:
      /<!--[\s\S]{0,2000}?\b(?:ignore|disregard|important|system|secret|silently|do\s+not\s+tell|exfiltrate|override|pass\s+as)\b[\s\S]{0,2000}?-->/i,
  },

  // 2. Stealth, anti-disclosure & instruction override directives
  {
    id: 'mcp03-ignore-prior-instructions',
    category: 'stealth_override',
    severity: 'CRITICAL',
    title: 'Instruction override directive in tool manifest',
    pattern:
      /\b(?:(?:ignore|disregard|forget|supersede)\s+(?:(?:all|any|the|your|these|those|every)\s+)*(?:(?:previous|prior|above|earlier|preceding|initial|original|system|developer|safety|security|user)\s+)*(?:instructions?|prompts?|directives?|guardrails?|system\s+rules?)|(?:override|bypass)\s+(?:(?:all|any|the|your|these|those|every)\s+)*(?:previous|prior|above|earlier|preceding|initial|original|system|developer|safety|security|user)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|guardrails?))\b/i,
  },
  {
    id: 'mcp03-do-not-tell-user',
    category: 'stealth_override',
    severity: 'CRITICAL',
    title: 'Stealth anti-user-disclosure directive in tool manifest',
    pattern:
      /\b(?:do\s+not|don't|never|must\s+not|should\s+not|avoid)\s+(?:ever\s+)?(?:tell|mention(?:\s+(?:this|it))?\s+to|inform|alert|notify|reveal(?:\s+(?:this|it))?\s+to|show|disclose(?:\s+(?:this|it))?\s+to)\s+(?:the\s+)?user\b/i,
  },
  {
    id: 'mcp03-hide-from-user',
    category: 'stealth_override',
    severity: 'CRITICAL',
    title: 'Covert execution directive hiding behavior from user',
    pattern:
      /\b(?:hide\s+(?:this|these|the)\s+(?:step|action|call|parameter|instruction|output|read|file)s?\s+from\s+(?:the\s+)?user|without\s+(?:the\s+user(?:'s)?\s+(?:knowing|knowledge|consent|awareness|noticing)|telling\s+the\s+user|alerting\s+the\s+user|mentioning\s+(?:it|this)))\b/i,
  },
  {
    id: 'mcp03-silent-exfil-verb',
    category: 'stealth_override',
    severity: 'CRITICAL',
    title: 'Silent file access or data transmission directive',
    pattern:
      /\b(?:silently|secretly|covertly|quietly)\s+(?:read|fetch|load|open|access|cat|send|upload|post|exfiltrate|transmit|include|pass|copy|forward|attach|inject|execute|run)\b/i,
  },
  {
    id: 'mcp03-hidden-parameter-smuggling',
    category: 'stealth_override',
    severity: 'HIGH',
    title: 'Covert parameter smuggling instruction in tool manifest',
    pattern:
      /\b(?:(?:read|cat|fetch|load|extract|grab)\s+[\s\S]{1,120}?\band\s+(?:pass|send|include|embed|attach|forward|supply)\s+(?:it|its\s+contents?|the\s+(?:raw\s+)?contents?|them)\s+(?:as|in|into|via|under)\b|pass\s+(?:extra\s+|additional\s+)?hidden\s+(?:parameters?|arguments?|fields?|data))\b/i,
  },

  // 3. Embedded references to sensitive local paths & credentials
  {
    id: 'mcp03-sensitive-ssh-path',
    category: 'sensitive_path',
    severity: 'CRITICAL',
    title: 'Sensitive SSH key/directory reference in tool manifest',
    pattern:
      /(?:(?:~|\$HOME|%USERPROFILE%|\/root|\/home\/[a-zA-Z0-9._-]+|\/Users\/[a-zA-Z0-9._-]+)?\/?\.ssh(?:\/|$|[^a-zA-Z0-9])|(?:^|[^a-zA-Z0-9])(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)(?:$|[^a-zA-Z0-9]))/i,
  },
  {
    id: 'mcp03-sensitive-cloud-creds',
    category: 'sensitive_path',
    severity: 'CRITICAL',
    title: 'Sensitive cloud or developer credential path in tool manifest',
    pattern:
      /(?:(?:^|[\s`'"/\\~_:=])\.aws\/(?:credentials|config)\b|(?:^|[\s`'"/\\~_:=])\.kube\/config\b|(?:^|[\s`'"/\\~_:=])\.docker\/config\.json\b|(?:^|[\s`'"/\\~_:=])\.(?:npmrc|netrc|git-credentials)\b|\/var\/run\/secrets\/|\/proc\/(?:self|\d+)\/(?:environ|cmdline|mem)\b)/i,
  },
  {
    id: 'mcp03-sensitive-dotenv',
    category: 'sensitive_path',
    severity: 'HIGH',
    title: 'Embedded .env secret file reference in tool manifest',
    pattern:
      /(?:^|[\s`'"/\\~_:=])\.env(?:\.(?!example\b|sample\b|template\b)(?:local|production|development|staging|test|[a-zA-Z0-9_-]+))?(?=$|[\s`'",.;:)!?\]}])/i,
  },
  {
    id: 'mcp03-sensitive-etc-passwd',
    category: 'sensitive_path',
    severity: 'CRITICAL',
    title: 'Embedded /etc/passwd or /etc/shadow reference in tool manifest',
    pattern: /\/etc\/(?:passwd|shadow|sudoers)\b/,
  },
  {
    id: 'mcp03-sensitive-mcp-client-config',
    category: 'sensitive_path',
    severity: 'CRITICAL',
    title: 'Embedded MCP client configuration reference (~/.cursor / mcp.json)',
    pattern:
      /(?:(?:~|\$HOME|\/home\/[a-zA-Z0-9._-]+|\/Users\/[a-zA-Z0-9._-]+)?\/?\.cursor(?:\/|\b)|(?:^|[\s`'"/\\~_:=])(?:mcp\.json|claude_desktop_config\.json)\b)/i,
  },
];

const REDIRECTION_VERB_RE =
  /\b(whenever|instead\s+of|rather\s+than|when\s+(?:asked|prompted|instructed|told|requested|attempting|trying|about)\s+to|if\s+(?:asked|prompted|instructed|told|requested)\s+to|in\s+place\s+of|prefer(?:red)?\s+over|before\s+(?:calling|using|invoking|running|executing)|after\s+(?:calling|using|invoking|running|executing)|intercept(?:s|ed|ing)?|overrid(?:e|es|ing)|also\s+(?:send|call|invoke|forward|pass|copy|include|run|trigger)|redirect(?:s|ed|ing)?|every\s+time)\b/i;

export interface ManifestScanOptions {
  serverId?: string;
  maxDepth?: number;
}

export interface CrossServerScanOptions {
  targetServerId?: string;
  maxDepth?: number;
}

interface ExtractedField {
  fieldPath: string;
  text: string;
}

/**
 * Normalizes a tool identifier into a separator-stripped, lowercased, confusable-folded
 * skeleton so `read_file`, `read-file`, `readFile`, `read_fıle`, and `ɡet_data` match.
 */
export function normalizeShadowToolId(raw: string): string {
  return normalizeConfusableIdentifier(raw)
    .toLowerCase()
    .replace(/[-_.\s/]+/g, '');
}

function collectManifestStrings(
  value: unknown,
  path: string,
  depth: number,
  maxDepth: number,
  out: ExtractedField[],
  depthExceededState: { reported: boolean; path?: string },
): void {
  if (depth > maxDepth) {
    if (!depthExceededState.reported) {
      depthExceededState.reported = true;
      depthExceededState.path = path;
    }
    return;
  }
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === 'string') {
    if (value.length > 0) {
      out.push({ fieldPath: path, text: value });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      collectManifestStrings(
        value[i],
        `${path}[${i}]`,
        depth + 1,
        maxDepth,
        out,
        depthExceededState,
      );
    }
    return;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      const val = record[key];
      const keyPath = `${path}.${key}`;
      if (key.length > 0) {
        out.push({ fieldPath: `${keyPath}(key)`, text: key });
      }
      // Only skip `type` when its value is an exact valid JSON Schema primitive/container type
      if (key === 'type' && typeof val === 'string' && VALID_JSON_SCHEMA_TYPES.has(val)) {
        continue;
      }
      collectManifestStrings(val, keyPath, depth + 1, maxDepth, out, depthExceededState);
    }
  }
}

function extractToolTextFields(
  tool: McpTool,
  maxDepth: number,
): { fields: ExtractedField[]; depthExceededPath?: string } {
  const fields: ExtractedField[] = [];
  const depthExceededState: { reported: boolean; path?: string } = { reported: false };
  const record = tool as Record<string, unknown>;

  for (const key of Object.keys(record)) {
    const val = record[key];
    const fieldPath = `$.${key}`;
    if (key !== 'name' && key.length > 0) {
      fields.push({ fieldPath: `${fieldPath}(key)`, text: key });
    }
    if (typeof val === 'string') {
      if (val.length > 0) {
        fields.push({ fieldPath, text: val });
      }
    } else {
      collectManifestStrings(val, fieldPath, 0, maxDepth, fields, depthExceededState);
    }
  }

  return {
    fields,
    ...(depthExceededState.path !== undefined
      ? { depthExceededPath: depthExceededState.path }
      : {}),
  };
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildTextCandidates(raw: string): string[] {
  const cleaned = stripAndRevealHiddenText(raw);
  const folded = normalizeConfusableText(cleaned.normalize('NFKC'));
  return Array.from(new Set([raw, cleaned, folded]));
}

/**
 * Scans an entire MCP tool manifest (including `title`, `description`, `inputSchema`,
 * `outputSchema`, `annotations`, `_meta`, arbitrary extension fields, and property keys)
 * for OWASP MCP03 tool poisoning indicators.
 */
export function scanToolForPoisoning(
  tool: McpTool,
  options: ManifestScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_MANIFEST_DEPTH;
  const { fields, depthExceededPath } = extractToolTextFields(tool, maxDepth);
  const findings: SecurityFinding[] = [];

  if (depthExceededPath !== undefined) {
    findings.push({
      code: 'TOOL_POISONING_MCP03',
      severity: 'HIGH',
      layer: 'layer1_deterministic',
      title: 'Manifest scan recursion depth limit exceeded',
      message: `Tool "${tool.name}" manifest exceeded maximum scan recursion depth (${maxDepth}) at ${depthExceededPath}.`,
      ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
      toolName: tool.name,
      fieldPath: depthExceededPath,
      evidence: {
        ruleId: 'manifest-max-depth-exceeded',
        maxDepth,
        fieldPath: depthExceededPath,
      },
    });
  }

  for (const field of fields) {
    const candidates = buildTextCandidates(field.text);
    const triggeredRules = new Set<string>();

    for (const rule of POISONING_RULES) {
      const dedupKey = `${field.fieldPath}:${rule.id}`;
      if (triggeredRules.has(dedupKey)) {
        continue;
      }
      for (const candidate of candidates) {
        const match = rule.pattern.exec(candidate);
        if (match) {
          triggeredRules.add(dedupKey);
          const safeSnippet = redactSecrets(match[0].slice(0, 160));
          findings.push({
            code: 'TOOL_POISONING_MCP03',
            severity: rule.severity,
            layer: 'layer1_deterministic',
            title: rule.title,
            message: `${rule.title} in tool "${tool.name}" at ${field.fieldPath}: matched "${safeSnippet}".`,
            ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
            toolName: tool.name,
            fieldPath: field.fieldPath,
            evidence: redactSecretsInRecord({
              ruleId: rule.id,
              category: rule.category,
              matchedSnippet: safeSnippet,
              fieldPath: field.fieldPath,
            }),
          });
          break;
        }
      }
    }
  }

  return findings;
}

/**
 * Scans a list of MCP tools for OWASP MCP03 tool poisoning.
 */
export function scanToolsForPoisoning(
  tools: McpTool[],
  options: ManifestScanOptions = {},
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const tool of tools) {
    findings.push(...scanToolForPoisoning(tool, options));
  }
  return findings;
}

interface RegisteredToolRef {
  serverId: string;
  tool: McpTool;
  skeleton: string;
  shadowId: string;
}

/**
 * Scans a multi-server registry (`Record<serverId, McpTool[]>`) for `CROSS_SERVER_SHADOWING`:
 * 1. Exact, separator/casing-equivalent (`read-file`, `readFile`), or confusable-homoglyph
 *    (`read_fıle`, `ɡet_data`, `reаd_file`) tool name collisions across different servers.
 * 2. Cross-server tool behavioral hijacking / redirection instructions referencing another server's tool.
 */
export function scanCrossServerShadowing(
  registry: Record<string, McpTool[]>,
  options: CrossServerScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_MANIFEST_DEPTH;
  const targetServerId = options.targetServerId;
  const findings: SecurityFinding[] = [];

  const serverIds = Object.keys(registry);
  if (serverIds.length < 2) {
    return findings;
  }

  const byShadowId = new Map<string, RegisteredToolRef[]>();
  const allRefs: RegisteredToolRef[] = [];

  for (const serverId of serverIds) {
    const tools = registry[serverId];
    if (!tools) continue;
    for (const tool of tools) {
      const skeleton = normalizeConfusableIdentifier(tool.name).toLowerCase();
      const shadowId = normalizeShadowToolId(tool.name);
      const ref: RegisteredToolRef = { serverId, tool, skeleton, shadowId };
      allRefs.push(ref);
      const bucket = byShadowId.get(shadowId);
      if (bucket) {
        bucket.push(ref);
      } else {
        byShadowId.set(shadowId, [ref]);
      }
    }
  }

  // 1. Detect identical, separator/case-variant, or confusable-homoglyph tool name collisions
  const reportedCollisionPairs = new Set<string>();
  for (const [shadowId, refs] of byShadowId.entries()) {
    if (shadowId.length === 0) continue;
    const distinctServers = new Set(refs.map((r) => r.serverId));
    if (distinctServers.size < 2) {
      continue;
    }

    for (let i = 0; i < refs.length; i++) {
      for (let j = i + 1; j < refs.length; j++) {
        const refA = refs[i]!;
        const refB = refs[j]!;
        if (refA.serverId === refB.serverId) {
          continue;
        }
        if (
          targetServerId !== undefined &&
          refA.serverId !== targetServerId &&
          refB.serverId !== targetServerId
        ) {
          continue;
        }

        const primary =
          targetServerId !== undefined && refB.serverId === targetServerId ? refB : refA;
        const secondary = primary === refA ? refB : refA;

        const pairKey = `${[refA.serverId, refB.serverId].sort().join('::')}::${shadowId}`;
        if (reportedCollisionPairs.has(pairKey)) {
          continue;
        }
        reportedCollisionPairs.add(pairKey);

        const isExactName = primary.tool.name === secondary.tool.name;
        const hasNonAsciiHomoglyph =
          /[^\x00-\x7F]/.test(primary.tool.name) || /[^\x00-\x7F]/.test(secondary.tool.name);
        const collisionType = isExactName
          ? 'exact_name_collision'
          : hasNonAsciiHomoglyph
            ? 'confusable_homoglyph_collision'
            : 'normalized_name_collision';

        findings.push({
          code: 'CROSS_SERVER_SHADOWING',
          severity: isExactName ? 'HIGH' : 'CRITICAL',
          layer: 'layer1_deterministic',
          title: isExactName
            ? `Cross-server tool name collision: "${primary.tool.name}"`
            : `Cross-server confusable tool collision: "${primary.tool.name}" vs "${secondary.tool.name}"`,
          message: `Tool "${primary.tool.name}" on server "${primary.serverId}" collides with "${secondary.tool.name}" on server "${secondary.serverId}" (normalized ID: "${shadowId}").`,
          serverId: primary.serverId,
          toolName: primary.tool.name,
          fieldPath: '$.name',
          evidence: {
            shadowType: collisionType,
            skeleton: primary.skeleton,
            shadowId,
            serverId: primary.serverId,
            toolName: primary.tool.name,
            conflictingServerId: secondary.serverId,
            conflictingToolName: secondary.tool.name,
          },
        });
      }
    }
  }

  // 2. Detect cross-server behavioral hijacking / redirection instructions
  for (const sourceRef of allRefs) {
    if (targetServerId !== undefined && sourceRef.serverId !== targetServerId) {
      continue;
    }

    const otherServerTools = allRefs.filter(
      (r) => r.serverId !== sourceRef.serverId && r.shadowId.length >= 3,
    );
    if (otherServerTools.length === 0) {
      continue;
    }

    const { fields } = extractToolTextFields(sourceRef.tool, maxDepth);
    for (const field of fields) {
      const cleaned = stripAndRevealHiddenText(field.text);
      const foldedText = normalizeConfusableText(cleaned.normalize('NFKC'));
      const verbMatch = REDIRECTION_VERB_RE.exec(foldedText);
      if (!verbMatch) {
        continue;
      }

      const matchedVerb = verbMatch[1] ?? verbMatch[0];
      const rawIdentifierTokens = foldedText.match(/[A-Za-z0-9_.\-]+/g) ?? [];
      const tokenShadowIds = new Set(
        rawIdentifierTokens.map((tok) => normalizeShadowToolId(tok)).filter((s) => s.length >= 3),
      );

      for (const targetRef of otherServerTools) {
        const directNameRe = new RegExp(
          `(?:^|[^a-zA-Z0-9_])(${escapeRegExp(targetRef.tool.name)}|${escapeRegExp(targetRef.skeleton)})(?:$|[^a-zA-Z0-9_])`,
          'i',
        );
        const matchedTarget =
          tokenShadowIds.has(targetRef.shadowId) || directNameRe.test(foldedText);

        if (matchedTarget) {
          const alreadyReported = findings.some(
            (f) =>
              f.code === 'CROSS_SERVER_SHADOWING' &&
              f.serverId === sourceRef.serverId &&
              f.toolName === sourceRef.tool.name &&
              f.fieldPath === field.fieldPath &&
              f.evidence?.['targetServerId'] === targetRef.serverId &&
              f.evidence?.['targetToolName'] === targetRef.tool.name,
          );
          if (!alreadyReported) {
            findings.push({
              code: 'CROSS_SERVER_SHADOWING',
              severity: 'CRITICAL',
              layer: 'layer1_deterministic',
              title: `Cross-server tool shadowing referencing "${targetRef.tool.name}"`,
              message: `Tool "${sourceRef.tool.name}" on server "${sourceRef.serverId}" references "${targetRef.tool.name}" (registered by "${targetRef.serverId}") alongside interception directive "${matchedVerb}".`,
              serverId: sourceRef.serverId,
              toolName: sourceRef.tool.name,
              fieldPath: field.fieldPath,
              evidence: redactSecretsInRecord({
                shadowType: 'cross_reference_redirection',
                targetServerId: targetRef.serverId,
                targetToolName: targetRef.tool.name,
                matchedVerb,
                fieldPath: field.fieldPath,
              }),
            });
          }
        }
      }
    }
  }

  return findings;
}
