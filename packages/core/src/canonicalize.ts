import { createHash } from 'node:crypto';
import type { McpTool } from './schemas/mcp.js';

/**
 * Hidden / dangerous Unicode code points checked BEFORE NFC normalization:
 * - Soft hyphen (U+00AD)
 * - Zero-width & format characters (U+200B..U+200F, U+FEFF, U+2060..U+2064)
 * - Bidirectional override/isolate controls (U+202A..U+202E, U+2066..U+2069)
 * - Unicode Tags block (U+E0000..U+E007F) used in invisible prompt injection
 */
const HIDDEN_UNICODE_REGEX =
  /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]/gu;

export interface HiddenCharMatch {
  path: string;
  codePoints: string[];
}

export interface CanonicalizationResult {
  canonicalJson: string;
  sha256: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  annotationsSha256?: string;
  hiddenCharsDetected: HiddenCharMatch[];
  wasNfcNormalized: boolean;
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function inspectAndNormalizeString(
  value: string,
  path: string,
  hiddenChars: HiddenCharMatch[],
  nfcState: { changed: boolean },
): string {
  const matches = value.match(HIDDEN_UNICODE_REGEX);
  if (matches && matches.length > 0) {
    const codePoints = Array.from(new Set(matches)).map((ch) => {
      const cp = ch.codePointAt(0);
      return cp !== undefined ? `U+${cp.toString(16).toUpperCase().padStart(4, '0')}` : 'UNKNOWN';
    });
    hiddenChars.push({ path, codePoints });
  }

  const normalized = value.normalize('NFC');
  if (normalized !== value) {
    nfcState.changed = true;
  }
  return normalized;
}

export function canonicalizeArbitraryValue(
  value: unknown,
  path = '$',
  hiddenChars: HiddenCharMatch[] = [],
  nfcState: { changed: boolean } = { changed: false },
): unknown {
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new Error(`Non-finite number encountered at ${path}`);
    }
    return value;
  }

  if (typeof value === 'string') {
    return inspectAndNormalizeString(value, path, hiddenChars, nfcState);
  }

  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      canonicalizeArbitraryValue(item, `${path}[${idx}]`, hiddenChars, nfcState),
    );
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const result: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      const val = record[key];
      if (val === undefined) {
        continue;
      }
      const normalizedKey = inspectAndNormalizeString(key, `${path}.${key}`, hiddenChars, nfcState);
      result[normalizedKey] = canonicalizeArbitraryValue(
        val,
        `${path}.${normalizedKey}`,
        hiddenChars,
        nfcState,
      );
    }
    return result;
  }

  throw new Error(`Unsupported value type (${typeof value}) at ${path}`);
}

/**
 * Produces a deterministic, key-order-independent canonical JSON representation
 * and SHA-256 digests for an MCP tool definition and its sub-fields.
 *
 * Order of operations:
 * 1. Raw hidden-character inspection (soft hyphen, zero-width, bidi controls, tag characters).
 * 2. UTF-8 NFC normalization check on all strings and object keys.
 * 3. Recursive lexicographical sorting of object keys (omitting undefined fields).
 * 4. Stable JSON serialization and lowercase hex SHA-256 hashing.
 */
export function canonicalizeToolDefinition(tool: McpTool): CanonicalizationResult {
  const hiddenCharsDetected: HiddenCharMatch[] = [];
  const nfcState = { changed: false };

  const normalizedName = inspectAndNormalizeString(
    tool.name,
    '$.name',
    hiddenCharsDetected,
    nfcState,
  );
  const normalizedDescription = inspectAndNormalizeString(
    tool.description ?? '',
    '$.description',
    hiddenCharsDetected,
    nfcState,
  );
  const canonicalInputSchema = canonicalizeArbitraryValue(
    tool.inputSchema,
    '$.inputSchema',
    hiddenCharsDetected,
    nfcState,
  );

  const canonicalObj: Record<string, unknown> = {};
  let annotationsSha256: string | undefined;

  if (tool.annotations !== undefined) {
    const canonicalAnnotations = canonicalizeArbitraryValue(
      tool.annotations,
      '$.annotations',
      hiddenCharsDetected,
      nfcState,
    );
    canonicalObj.annotations = canonicalAnnotations;
    annotationsSha256 = sha256Hex(JSON.stringify(canonicalAnnotations));
  }

  canonicalObj.description = normalizedDescription;
  canonicalObj.inputSchema = canonicalInputSchema;
  canonicalObj.name = normalizedName;

  const canonicalJson = JSON.stringify(canonicalObj);
  const sha256 = sha256Hex(canonicalJson);
  const descriptionSha256 = sha256Hex(JSON.stringify(normalizedDescription));
  const inputSchemaSha256 = sha256Hex(JSON.stringify(canonicalInputSchema));

  return {
    canonicalJson,
    sha256,
    descriptionSha256,
    inputSchemaSha256,
    ...(annotationsSha256 !== undefined ? { annotationsSha256 } : {}),
    hiddenCharsDetected,
    wasNfcNormalized: nfcState.changed,
  };
}
