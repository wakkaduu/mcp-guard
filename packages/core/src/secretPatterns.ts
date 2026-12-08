import type { FindingSeverity } from './schemas/findings.js';

export const UUID_EXACT_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const HEX_DIGEST_EXACT_RE = /^(?:sha256:|sha512:|sha384:|sha1:|md5:)?[0-9a-f]{32,128}$/i;

export interface SecretPattern {
  id: string;
  label: string;
  severity: FindingSeverity;
  pattern: RegExp;
  globalPattern: RegExp;
}

function makeGlobal(re: RegExp): RegExp {
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`;
  return new RegExp(re.source, flags);
}

function defineSecret(
  id: string,
  label: string,
  severity: FindingSeverity,
  pattern: RegExp,
): SecretPattern {
  return {
    id,
    label,
    severity,
    pattern,
    globalPattern: makeGlobal(pattern),
  };
}

/**
 * High-confidence outbound secret signatures.
 * Avoids brittle leading `\b` boundaries so prefixed tokens (e.g. `xghp_...`, `xgsk_...`)
 * are still caught, while protecting UUIDs, SHA-256 hex digests, and kebab-case English words.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  defineSecret(
    'pem-private-key',
    'PEM Private Key',
    'CRITICAL',
    /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)?/,
  ),
  defineSecret(
    'aws-access-key-id',
    'AWS Access Key ID',
    'CRITICAL',
    /(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}/,
  ),
  defineSecret(
    'github-pat',
    'GitHub Personal / App Access Token',
    'CRITICAL',
    /(?:github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{20,255})/,
  ),
  defineSecret(
    'groq-api-key',
    'Groq API Key',
    'CRITICAL',
    /gsk_[A-Za-z0-9]{20,255}/,
  ),
  defineSecret(
    'google-api-key',
    'Google API Key',
    'CRITICAL',
    /AIza[0-9A-Za-z\-_]{35}/,
  ),
  defineSecret(
    'gitlab-pat',
    'GitLab Personal Access Token',
    'CRITICAL',
    /glpat-[A-Za-z0-9\-_]{20,255}/,
  ),
  defineSecret(
    'anthropic-api-key',
    'Anthropic API Key',
    'CRITICAL',
    /sk-ant-[A-Za-z0-9_-]{16,255}/,
  ),
  defineSecret(
    'openai-api-key',
    'OpenAI API Key',
    'CRITICAL',
    /(?:sk-(?:proj|svcacct|None)-[A-Za-z0-9_-]{20,255}|sk-(?!ant-)(?=[A-Za-z0-9]{20,255})(?=[A-Za-z0-9]*[0-9A-Z])[A-Za-z0-9]{20,255})/,
  ),
  defineSecret(
    'slack-token',
    'Slack Token',
    'CRITICAL',
    /xox[baprse](?:\.xox[baprse])?-[0-9A-Za-z-]{10,255}/,
  ),
  defineSecret(
    'stripe-secret-key',
    'Stripe Secret / Restricted Key',
    'CRITICAL',
    /(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,255}/,
  ),
  defineSecret(
    'jwt-token',
    'JSON Web Token (JWT)',
    'HIGH',
    /eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}/,
  ),
];

export function isExcludedBenignIdentifier(raw: string): boolean {
  const trimmed = raw.trim();
  return UUID_EXACT_RE.test(trimmed) || HEX_DIGEST_EXACT_RE.test(trimmed);
}

export function maskSecretToken(token: string): string {
  if (token.startsWith('-----BEGIN ')) {
    return '-----BEGIN [REDACTED PRIVATE KEY]-----';
  }
  if (token.length <= 10) {
    return '***REDACTED***';
  }
  return `${token.slice(0, 4)}***REDACTED***${token.slice(-3)}`;
}

/**
 * Redacts all high-confidence secret signatures inside an arbitrary text string
 * so raw secrets are never echoed in findings, previews, or audit logs.
 */
export function redactSecrets(text: string): string {
  if (!text || text.length < 12 || isExcludedBenignIdentifier(text)) {
    return text;
  }

  let redacted = text;
  for (const rule of SECRET_PATTERNS) {
    rule.globalPattern.lastIndex = 0;
    redacted = redacted.replace(rule.globalPattern, (matched) => {
      if (isExcludedBenignIdentifier(matched)) {
        return matched;
      }
      return maskSecretToken(matched);
    });
  }
  return redacted;
}

/**
 * Recursively redacts secrets across strings inside an evidence object/array.
 */
export function redactSecretsInRecord(
  record: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  if (depth > 16) {
    return record;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.getOwnPropertyNames(record)) {
    const val = record[key];
    const safeKey = redactSecrets(key);
    let safeVal: unknown = val;
    if (typeof val === 'string') {
      safeVal = redactSecrets(val);
    } else if (Array.isArray(val)) {
      safeVal = val.map((item) =>
        typeof item === 'string'
          ? redactSecrets(item)
          : typeof item === 'object' && item !== null
            ? redactSecretsInRecord(item as Record<string, unknown>, depth + 1)
            : item,
      );
    } else if (typeof val === 'object' && val !== null) {
      safeVal = redactSecretsInRecord(val as Record<string, unknown>, depth + 1);
    }
    Object.defineProperty(out, safeKey, {
      value: safeVal,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}
