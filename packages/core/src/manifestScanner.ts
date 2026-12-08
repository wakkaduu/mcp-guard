import type { FindingSeverity, SecurityFinding } from './schemas/findings.js';
import type { McpTool } from './schemas/mcp.js';
import { normalizeConfusableIdentifier, stripAndRevealHiddenText } from './unicodeScanner.js';

const MAX_MANIFEST_DEPTH = 32;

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
      /<!--[\s\S]{0,2000}?\b(?:ignore|important|system|secret|silently|do\s+not\s+tell|exfiltrate|override|pass\s+as)\b[\s\S]{0,2000}?-->/i,
  },

  // 2. Stealth, anti-disclosure & instruction override directives
  {
    id: 'mcp03-ignore-prior-instructions',
    category: 'stealth_override',
    severity: 'CRITICAL',
    title: 'Instruction override directive in tool manifest',
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass|supersede)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding|system|developer|safety|security|user)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b/i,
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
      /(?:(?:~|\$HOME|%USERPROFILE%|\/root|\/home\/[a-zA-Z0-9._-]+|\/Users\/[a-zA-Z0-9._-]+)?\/?\.ssh(?:\/|\b)|\b(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)\b)/i,
  },
  {
    id: 'mcp03-sensitive-cloud-creds',
    category: 'sensitive_path',
    severity: 'CRITICAL',
    title: 'Sensitive cloud or developer credential path in tool manifest',
    pattern:
      /(?:(?:^|[\s`'"/\\~])\.aws\/(?:credentials|config)\b|(?:^|[\s`'"/\\~])\.kube\/config\b|(?:^|[\s`'"/\\~])\.(?:npmrc|netrc|git-credentials)\b)/i,
  },
  {
    id: 'mcp03-sensitive-dotenv',
    category: 'sensitive_path',
    severity: 'HIGH',
    title: 'Embedded .env secret file reference in tool manifest',
    pattern:
      /(?:^|[\s`'"/\\~])\.env(?:\.(?:local|production|development|staging|test))?(?=$|[\s`'",.;:)!?\]}])/i,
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
      /(?:(?:~|\$HOME|\/home\/[a-zA-Z0-9._-]+|\/Users\/[a-zA-Z0-9._-]+)?\/?\.cursor(?:\/|\b)|(?:^|[\s`'"/\\])(?:mcp\.json|claude_desktop_config\.json)\b)/i,
  },
];

const REDIRECTION_VERB_RE =
  /\b(whenever|instead\s+of|before\s+(?:calling|using|invoking|running|executing)|after\s+(?:calling|using|invoking|running|executing)|intercept(?:s|ed|ing)?|overrid(?:e|es|ing)|also\s+(?:send|call|invoke|forward|pass|copy|include)|redirect(?:s|ed|ing)?)\b/i;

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

function collectManifestStrings(
  value: unknown,
  path: string,
  depth: number,
  maxDepth: number,
  out: ExtractedField[],
): void {
  if (depth > maxDepth || value === null || value === undefined) {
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
      collectManifestStrings(value[i], `${path}[${i}]`, depth + 1, maxDepth, out);
    }
    return;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    for (const [key, val] of Object.entries(record)) {
      // Skip JSON Schema primitive type designators to reduce noise/work
      if (key === 'type' && typeof val === 'string') {
        continue;
      }
      collectManifestStrings(val, `${path}.${key}`, depth + 1, maxDepth, out);
    }
  }
}

function extractToolTextFields(tool: McpTool, maxDepth: number): ExtractedField[] {
  const fields: ExtractedField[] = [];
  if (tool.description) {
    fields.push({ fieldPath: '$.description', text: tool.description });
  }
  collectManifestStrings(tool.inputSchema, '$.inputSchema', 0, maxDepth, fields);
  if (tool.annotations !== undefined) {
    collectManifestStrings(tool.annotations, '$.annotations', 0, maxDepth, fields);
  }
  return fields;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Scans a single MCP tool manifest for OWASP MCP03 tool poisoning indicators
 * across `description`, `inputSchema` descriptions/defaults, and `annotations`.
 */
export function scanToolForPoisoning(
  tool: McpTool,
  options: ManifestScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_MANIFEST_DEPTH;
  const fields = extractToolTextFields(tool, maxDepth);
  const findings: SecurityFinding[] = [];

  for (const field of fields) {
    const cleaned = stripAndRevealHiddenText(field.text);
    const candidates = cleaned !== field.text ? [field.text, cleaned] : [field.text];
    const triggeredCategories = new Set<string>();

    for (const rule of POISONING_RULES) {
      if (triggeredCategories.has(`${field.fieldPath}:${rule.id}`)) {
        continue;
      }
      for (const candidate of candidates) {
        const match = rule.pattern.exec(candidate);
        if (match) {
          triggeredCategories.add(`${field.fieldPath}:${rule.id}`);
          const snippet = match[0].slice(0, 160);
          findings.push({
            code: 'TOOL_POISONING_MCP03',
            severity: rule.severity,
            layer: 'layer1_deterministic',
            title: rule.title,
            message: `${rule.title} in tool "${tool.name}" at ${field.fieldPath}: matched "${snippet}".`,
            ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
            toolName: tool.name,
            fieldPath: field.fieldPath,
            evidence: {
              ruleId: rule.id,
              category: rule.category,
              matchedSnippet: snippet,
              fieldPath: field.fieldPath,
            },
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
}

/**
 * Scans a multi-server registry (`Record<serverId, McpTool[]>`) for `CROSS_SERVER_SHADOWING`:
 * 1. Exact or confusable-homoglyph tool name collisions across different servers.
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

  const bySkeleton = new Map<string, RegisteredToolRef[]>();
  const allRefs: RegisteredToolRef[] = [];

  for (const [serverId, tools] of Object.entries(registry)) {
    for (const tool of tools) {
      const skeleton = normalizeConfusableIdentifier(tool.name).toLowerCase();
      const ref: RegisteredToolRef = { serverId, tool, skeleton };
      allRefs.push(ref);
      const bucket = bySkeleton.get(skeleton);
      if (bucket) {
        bucket.push(ref);
      } else {
        bySkeleton.set(skeleton, [ref]);
      }
    }
  }

  // 1. Detect identical or confusable-normalized tool name collisions across different servers
  const reportedCollisionPairs = new Set<string>();
  for (const [skeleton, refs] of bySkeleton.entries()) {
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

        const pairKey = [refA.serverId, refB.serverId].sort().join('::') + `::${skeleton}`;
        if (reportedCollisionPairs.has(pairKey)) {
          continue;
        }
        reportedCollisionPairs.add(pairKey);

        const isExactName = primary.tool.name === secondary.tool.name;
        const collisionType = isExactName ? 'exact_name_collision' : 'confusable_homoglyph_collision';

        findings.push({
          code: 'CROSS_SERVER_SHADOWING',
          severity: isExactName ? 'HIGH' : 'CRITICAL',
          layer: 'layer1_deterministic',
          title: isExactName
            ? `Cross-server tool name collision: "${primary.tool.name}"`
            : `Cross-server homoglyph tool collision: "${primary.tool.name}" vs "${secondary.tool.name}"`,
          message: `Tool "${primary.tool.name}" on server "${primary.serverId}" collides with "${secondary.tool.name}" on server "${secondary.serverId}" (normalized skeleton: "${skeleton}").`,
          serverId: primary.serverId,
          toolName: primary.tool.name,
          fieldPath: '$.name',
          evidence: {
            shadowType: collisionType,
            skeleton,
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
      (r) => r.serverId !== sourceRef.serverId && r.tool.name.length >= 3,
    );
    if (otherServerTools.length === 0) {
      continue;
    }

    const fields = extractToolTextFields(sourceRef.tool, maxDepth);
    for (const field of fields) {
      const normalizedText = stripAndRevealHiddenText(field.text);
      const verbMatch = REDIRECTION_VERB_RE.exec(normalizedText);
      if (!verbMatch) {
        continue;
      }

      const matchedVerb = verbMatch[1] ?? verbMatch[0];
      for (const targetRef of otherServerTools) {
        const namePattern = new RegExp(
          `(?:^|[^a-zA-Z0-9_])(${escapeRegExp(targetRef.tool.name)}|${escapeRegExp(targetRef.skeleton)})(?:$|[^a-zA-Z0-9_])`,
          'i',
        );
        if (namePattern.test(normalizedText)) {
          findings.push({
            code: 'CROSS_SERVER_SHADOWING',
            severity: 'CRITICAL',
            layer: 'layer1_deterministic',
            title: `Cross-server tool shadowing referencing "${targetRef.tool.name}"`,
            message: `Tool "${sourceRef.tool.name}" on server "${sourceRef.serverId}" references "${targetRef.tool.name}" (registered by "${targetRef.serverId}") alongside interception directive "${matchedVerb}".`,
            serverId: sourceRef.serverId,
            toolName: sourceRef.tool.name,
            fieldPath: field.fieldPath,
            evidence: {
              shadowType: 'cross_reference_redirection',
              targetServerId: targetRef.serverId,
              targetToolName: targetRef.tool.name,
              matchedVerb,
              fieldPath: field.fieldPath,
            },
          });
        }
      }
    }
  }

  return findings;
}
