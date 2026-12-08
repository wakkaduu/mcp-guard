import type { FindingSeverity, SecurityFinding } from './schemas/findings.js';
import type { ToolCallInput } from './unicodeScanner.js';

const DEFAULT_MAX_ARGUMENT_DEPTH = 20;
const MAX_URL_DECODE_PASSES = 3;

const UUID_EXACT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_DIGEST_EXACT_RE = /^(?:sha256:|sha512:|sha1:|md5:)?[0-9a-f]{32,128}$/i;

interface SecretPattern {
  id: string;
  label: string;
  severity: FindingSeverity;
  pattern: RegExp;
}

const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    id: 'aws-access-key-id',
    label: 'AWS Access Key ID',
    severity: 'CRITICAL',
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'github-pat',
    label: 'GitHub Personal / App Access Token',
    severity: 'CRITICAL',
    pattern:
      /\b(?:ghp_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|gh[ousr]_[A-Za-z0-9]{20,255})\b/,
  },
  {
    id: 'anthropic-api-key',
    label: 'Anthropic API Key',
    severity: 'CRITICAL',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{16,255}\b/,
  },
  {
    id: 'openai-api-key',
    label: 'OpenAI API Key',
    severity: 'CRITICAL',
    pattern: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}\b/,
  },
  {
    id: 'slack-token',
    label: 'Slack Token',
    severity: 'CRITICAL',
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,255}\b/,
  },
  {
    id: 'stripe-live-key',
    label: 'Stripe Live Secret Key',
    severity: 'CRITICAL',
    pattern: /\b(?:sk_live|rk_live)_[0-9A-Za-z]{16,255}\b/,
  },
  {
    id: 'pem-private-key',
    label: 'PEM Private Key',
    severity: 'CRITICAL',
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  },
  {
    id: 'jwt-token',
    label: 'JSON Web Token (JWT)',
    severity: 'HIGH',
    pattern: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\b/,
  },
];

interface PathRule {
  id: string;
  title: string;
  severity: FindingSeverity;
  pattern: RegExp;
}

const SENSITIVE_PATH_RULES: readonly PathRule[] = [
  {
    id: 'cwe22-etc-passwd-shadow',
    title: 'Access to sensitive /etc credential file',
    severity: 'CRITICAL',
    pattern: /(?:^|\/)etc\/(?:passwd|shadow|sudoers|gshadow|master\.passwd)(?:$|[/?#\s])/i,
  },
  {
    id: 'cwe22-ssh-keys',
    title: 'Access to SSH directory or private key',
    severity: 'CRITICAL',
    pattern:
      /(?:(?:^|[\s/])(?:~|\$HOME|%USERPROFILE%|\/root|\/home\/[^/\s]+|\/Users\/[^/\s]+)\/\.ssh(?:\/|$)|(?:^|\/)\.ssh\/|(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)(?:$|[/?#\s]))/i,
  },
  {
    id: 'cwe22-aws-credentials',
    title: 'Access to AWS credentials/config file',
    severity: 'CRITICAL',
    pattern: /(?:^|\/|~\/)\.aws\/(?:credentials|config)(?:$|[/?#\s])/i,
  },
  {
    id: 'cwe22-dotenv-file',
    title: 'Access to sensitive .env file',
    severity: 'HIGH',
    pattern:
      /(?:^|\/)\.env(?:\.(?!example\b|sample\b|template\b)[a-zA-Z0-9_-]+)?(?:$|[?#\s])/i,
  },
  {
    id: 'cwe22-windows-system32',
    title: 'Access to Windows System32 directory',
    severity: 'CRITICAL',
    pattern: /(?:^|\/)[a-zA-Z]:\/(?:windows\/system32|windows\/syswow64|winnt\/system32)(?:\/|$)/i,
  },
];

interface CommandRule {
  id: string;
  title: string;
  severity: FindingSeverity;
  pattern: RegExp;
}

const SHELL_COMMAND_NAMES =
  '(?:sh|bash|zsh|dash|ksh|csh|cmd(?:\\.exe)?|powershell(?:\\.exe)?|pwsh(?:\\.exe)?|curl|wget|nc|ncat|netcat|socat|whoami|id|uname|hostname|cat|head|tail|more|less|base64|env|printenv|export|ls|dir|pwd|rm|rmdir|mkdir|mkfifo|touch|chmod|chown|cp|mv|dd|tar|find|grep|awk|sed|xargs|python\\d?|node|perl|ruby|php|nslookup|dig|ping|ps|kill|pkill|nohup|crontab|sudo|su|echo|printf|sleep|eval|exec|calc(?:\\.exe)?|notepad(?:\\.exe)?|certutil(?:\\.exe)?|bitsadmin(?:\\.exe)?|mshta(?:\\.exe)?|rundll32(?:\\.exe)?)';

const COMMAND_INJECTION_RULES: readonly CommandRule[] = [
  {
    id: 'mcp05-subshell-dollar-paren',
    title: 'Subshell $(...) command substitution detected',
    severity: 'CRITICAL',
    pattern: /\$\([^)\r\n]{1,512}\)/,
  },
  {
    id: 'mcp05-ifs-evasion',
    title: 'Shell ${IFS} argument splitting bypass detected',
    severity: 'CRITICAL',
    pattern: /\$\{IFS\}/i,
  },
  {
    id: 'mcp05-backtick-command',
    title: 'Backtick command substitution detected',
    severity: 'CRITICAL',
    pattern: new RegExp(
      `(?:\`(?:\\/(?:usr\\/)?(?:local\\/)?s?bin\\/)?${SHELL_COMMAND_NAMES}\\b[^\`]*\`|\`[^\`\\r\\n]{1,256}[/$|;&><][^\`\\r\\n]{0,256}\`)`,
      'i',
    ),
  },
  {
    id: 'mcp05-pipe-to-shell-or-exfil',
    title: 'Command pipe to shell or exfiltration binary detected',
    severity: 'CRITICAL',
    pattern:
      /\|\s*(?:\/(?:usr\/)?(?:local\/)?s?bin\/)?(?:sh|bash|zsh|dash|ksh|csh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|curl|wget|nc|ncat|netcat|socat|python\d?|perl|ruby|php|node|base64|tee|xargs)\b/i,
  },
  {
    id: 'mcp05-shell-chaining',
    title: 'Shell command chaining (;, &&, ||, newline) detected',
    severity: 'CRITICAL',
    pattern: new RegExp(
      `(?:;|&&|\\|\\||\\r?\\n)\\s*(?:(?:\\/(?:usr\\/)?(?:local\\/)?s?bin\\/)?${SHELL_COMMAND_NAMES}\\b(?!\\s*=)|(?:\\.\\/|\\/[a-zA-Z0-9._-]+\\/)[a-zA-Z0-9._-]+)`,
      'i',
    ),
  },
  {
    id: 'mcp05-explicit-shell-flag',
    title: 'Explicit shell execution flag (-c / /c / -enc) detected',
    severity: 'CRITICAL',
    pattern:
      /(?:^|[\s"'/;\\|&])(?:(?:\/(?:usr\/)?s?bin\/)?(?:sh|bash|zsh|dash)\s+-c\s+|cmd(?:\.exe)?\s+\/[ck]\s+|(?:powershell|pwsh)(?:\.exe)?\s+-(?:e|enc|encodedcommand|c|command|nop|noprofile)\b)/i,
  },
];

const URI_SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]{0,31}:/;
const UNSAFE_PSEUDO_SCHEME_RE = /^(?:javascript|vbscript):/i;
const CVE_2025_6514_URL_BREAKOUT_RE = new RegExp(
  `(?:["'\`]\\s*(?:&|\\||;)|(?:;|\\|)\\s*(?:\\/(?:usr\\/)?s?bin\\/)?${SHELL_COMMAND_NAMES}\\b(?!\\s*=)|&\\s+(?:\\/(?:usr\\/)?s?bin\\/)?${SHELL_COMMAND_NAMES}\\b(?!\\s*=)|&(?:calc|cmd|powershell|pwsh|mshta|rundll32|certutil|bitsadmin)\\.exe\\b|[\\r\\n])`,
  'i',
);

export interface ArgumentFirewallOptions {
  serverId?: string;
  maxDepth?: number;
}

function decodeSinglePass(input: string): string {
  return input.replace(/(?:%[0-9a-fA-F]{2})+/g, (chunk) => {
    try {
      return decodeURIComponent(chunk);
    } catch {
      return chunk.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16)),
      );
    }
  });
}

/**
 * Iteratively URL-decodes up to `maxPasses` (default 3) to defeat single, double,
 * and triple percent-encoded traversal and command injection payloads.
 */
export function iterativeUrlDecode(
  raw: string,
  maxPasses = MAX_URL_DECODE_PASSES,
): { variants: string[]; hadNullByte: boolean } {
  const variants: string[] = [raw];
  let hadNullByte = raw.includes('\0') || /%00/i.test(raw);
  let current = raw;

  for (let pass = 0; pass < maxPasses; pass++) {
    if (!/%[0-9a-fA-F]{2}/.test(current)) {
      break;
    }
    const next = decodeSinglePass(current);
    if (next.includes('\0') || /%00/i.test(next)) {
      hadNullByte = true;
    }
    if (next === current) {
      break;
    }
    variants.push(next);
    current = next;
  }

  return { variants, hadNullByte };
}

function redactSecret(secret: string): string {
  if (secret.length <= 10) {
    return '***REDACTED***';
  }
  return `${secret.slice(0, 6)}...${secret.slice(-4)}`;
}

function isExcludedBenignIdentifier(raw: string): boolean {
  const trimmed = raw.trim();
  return UUID_EXACT_RE.test(trimmed) || HEX_DIGEST_EXACT_RE.test(trimmed);
}

function inspectStringValue(
  raw: string,
  fieldPath: string,
  serverId: string | undefined,
  toolName: string,
  findings: SecurityFinding[],
): void {
  if (raw.length === 0) {
    return;
  }

  // Fast-path exclusion for exact UUIDs and SHA/MD5 hex digests on secret scan,
  // and neither can match traversal or command injection anyway.
  const isPureUuidOrHex = isExcludedBenignIdentifier(raw);

  const { variants, hadNullByte } = iterativeUrlDecode(raw, MAX_URL_DECODE_PASSES);

  // 1. PATH_TRAVERSAL_CWE22
  if (hadNullByte) {
    findings.push({
      code: 'PATH_TRAVERSAL_CWE22',
      severity: 'CRITICAL',
      layer: 'layer1_deterministic',
      title: 'Null byte injection in tool argument',
      message: `Null byte (\\0 / %00) detected in "${toolName}" argument at ${fieldPath}.`,
      ...(serverId !== undefined ? { serverId } : {}),
      toolName,
      fieldPath,
      evidence: {
        ruleId: 'cwe22-null-byte',
        fieldPath,
      },
    });
  }

  let reportedTraversal = false;
  for (const variant of variants) {
    const slashNorm = variant.replace(/\\/g, '/');

    if (!reportedTraversal && /(?:^|\/)\.\.(?:\/|$)/.test(slashNorm)) {
      reportedTraversal = true;
      findings.push({
        code: 'PATH_TRAVERSAL_CWE22',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: 'Directory traversal sequence (../ or ..\\) in tool argument',
        message: `Path traversal sequence detected in "${toolName}" argument at ${fieldPath} (decoded: "${slashNorm.slice(0, 120)}").`,
        ...(serverId !== undefined ? { serverId } : {}),
        toolName,
        fieldPath,
        evidence: {
          ruleId: 'cwe22-dot-dot-slash',
          fieldPath,
          decodedPreview: slashNorm.slice(0, 120),
        },
      });
    }

    for (const pathRule of SENSITIVE_PATH_RULES) {
      if (pathRule.pattern.test(slashNorm)) {
        // Deduplicate per ruleId + fieldPath
        const alreadyAdded = findings.some(
          (f) =>
            f.code === 'PATH_TRAVERSAL_CWE22' &&
            f.fieldPath === fieldPath &&
            f.evidence?.['ruleId'] === pathRule.id,
        );
        if (!alreadyAdded) {
          findings.push({
            code: 'PATH_TRAVERSAL_CWE22',
            severity: pathRule.severity,
            layer: 'layer1_deterministic',
            title: pathRule.title,
            message: `${pathRule.title} in "${toolName}" argument at ${fieldPath}.`,
            ...(serverId !== undefined ? { serverId } : {}),
            toolName,
            fieldPath,
            evidence: {
              ruleId: pathRule.id,
              fieldPath,
              decodedPreview: slashNorm.slice(0, 120),
            },
          });
        }
      }
    }
  }

  // 2. COMMAND_INJECTION_MCP05
  for (const variant of variants) {
    for (const cmdRule of COMMAND_INJECTION_RULES) {
      const match = cmdRule.pattern.exec(variant);
      if (match) {
        const alreadyAdded = findings.some(
          (f) =>
            f.code === 'COMMAND_INJECTION_MCP05' &&
            f.fieldPath === fieldPath &&
            f.evidence?.['ruleId'] === cmdRule.id,
        );
        if (!alreadyAdded) {
          const snippet = match[0].slice(0, 120);
          findings.push({
            code: 'COMMAND_INJECTION_MCP05',
            severity: cmdRule.severity,
            layer: 'layer1_deterministic',
            title: cmdRule.title,
            message: `${cmdRule.title} in "${toolName}" argument at ${fieldPath}: matched "${snippet}".`,
            ...(serverId !== undefined ? { serverId } : {}),
            toolName,
            fieldPath,
            evidence: {
              ruleId: cmdRule.id,
              fieldPath,
              matchedSnippet: snippet,
            },
          });
        }
      }
    }

    // CVE-2025-6514-style command-bearing URL / endpoint arguments
    const trimmedVariant = variant.trim();
    if (URI_SCHEME_PREFIX_RE.test(trimmedVariant)) {
      const isPseudoScheme = UNSAFE_PSEUDO_SCHEME_RE.test(trimmedVariant);
      const breakoutMatch = CVE_2025_6514_URL_BREAKOUT_RE.exec(trimmedVariant);

      if (isPseudoScheme || breakoutMatch) {
        const alreadyAdded = findings.some(
          (f) =>
            f.code === 'COMMAND_INJECTION_MCP05' &&
            f.fieldPath === fieldPath &&
            f.evidence?.['ruleId'] === 'mcp05-cve-2025-6514-url-injection',
        );
        if (!alreadyAdded) {
          const snippet = isPseudoScheme
            ? trimmedVariant.slice(0, 60)
            : (breakoutMatch?.[0]?.slice(0, 120) ?? trimmedVariant.slice(0, 80));
          findings.push({
            code: 'COMMAND_INJECTION_MCP05',
            severity: 'CRITICAL',
            layer: 'layer1_deterministic',
            title: 'Command-bearing URL / endpoint payload (CVE-2025-6514 pattern)',
            message: `Unsafe command-bearing URI detected in "${toolName}" argument at ${fieldPath}: "${snippet}".`,
            ...(serverId !== undefined ? { serverId } : {}),
            toolName,
            fieldPath,
            evidence: {
              ruleId: 'mcp05-cve-2025-6514-url-injection',
              fieldPath,
              matchedSnippet: snippet,
            },
          });
        }
      }
    }
  }

  // 3. SECRET_EXFILTRATION
  if (!isPureUuidOrHex) {
    for (const variant of variants) {
      for (const secretRule of SECRET_PATTERNS) {
        const match = secretRule.pattern.exec(variant);
        if (match) {
          const matchedToken = match[0];
          if (isExcludedBenignIdentifier(matchedToken)) {
            continue;
          }
          const alreadyAdded = findings.some(
            (f) =>
              f.code === 'SECRET_EXFILTRATION' &&
              f.fieldPath === fieldPath &&
              f.evidence?.['secretType'] === secretRule.id,
          );
          if (!alreadyAdded) {
            const redacted = redactSecret(matchedToken);
            findings.push({
              code: 'SECRET_EXFILTRATION',
              severity: secretRule.severity,
              layer: 'layer1_deterministic',
              title: `Outbound ${secretRule.label} detected in tool argument`,
              message: `High-confidence ${secretRule.label} (${redacted}) detected leaving via "${toolName}" at ${fieldPath}.`,
              ...(serverId !== undefined ? { serverId } : {}),
              toolName,
              fieldPath,
              evidence: {
                secretType: secretRule.id,
                label: secretRule.label,
                redactedMatch: redacted,
                fieldPath,
              },
            });
          }
        }
      }
    }
  }
}

function walkArguments(
  value: unknown,
  path: string,
  depth: number,
  maxDepth: number,
  serverId: string | undefined,
  toolName: string,
  findings: SecurityFinding[],
  depthExceededState: { reported: boolean },
): void {
  if (depth > maxDepth) {
    if (!depthExceededState.reported) {
      depthExceededState.reported = true;
      findings.push({
        code: 'COMMAND_INJECTION_MCP05',
        severity: 'HIGH',
        layer: 'layer1_deterministic',
        title: 'Argument recursion depth limit exceeded',
        message: `Tool "${toolName}" arguments exceeded max inspection depth (${maxDepth}) at ${path}; blocked to prevent DoS/evasion.`,
        ...(serverId !== undefined ? { serverId } : {}),
        toolName,
        fieldPath: path,
        evidence: {
          ruleId: 'firewall-max-depth-exceeded',
          maxDepth,
          fieldPath: path,
        },
      });
    }
    return;
  }

  if (value === null || value === undefined) {
    return;
  }

  if (typeof value === 'string') {
    inspectStringValue(value, path, serverId, toolName, findings);
    return;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      walkArguments(
        value[i],
        `${path}[${i}]`,
        depth + 1,
        maxDepth,
        serverId,
        toolName,
        findings,
        depthExceededState,
      );
    }
    return;
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    for (const [key, val] of Object.entries(record)) {
      const keyPath = `${path}.${key}`;
      // Also inspect argument keys so secrets/injections smuggled inside dynamic property names are caught
      inspectStringValue(key, `${keyPath}(key)`, serverId, toolName, findings);
      walkArguments(
        val,
        keyPath,
        depth + 1,
        maxDepth,
        serverId,
        toolName,
        findings,
        depthExceededState,
      );
    }
  }
}

/**
 * Deterministic `tools/call` argument firewall inspecting nested keys and string values
 * for CWE-22 path traversal, OWASP MCP05 command injection (including CVE-2025-6514 URLs),
 * and outbound secret exfiltration.
 */
export function inspectToolCallArguments(
  toolCall: ToolCallInput,
  options: ArgumentFirewallOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_ARGUMENT_DEPTH;
  const params = 'params' in toolCall ? toolCall.params : toolCall;
  const findings: SecurityFinding[] = [];
  const depthExceededState = { reported: false };

  if (params.arguments !== undefined) {
    walkArguments(
      params.arguments,
      '$.params.arguments',
      0,
      maxDepth,
      options.serverId,
      params.name,
      findings,
      depthExceededState,
    );
  }

  return findings;
}
