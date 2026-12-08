import { createHash } from 'node:crypto';
import type { McpTool } from './schemas/mcp.js';
import { findRawHiddenCodePoints } from './unicodeTables.js';

export const MAX_CANONICAL_DEPTH = 64;
const OMITTED_SENTINEL = '__MCP_GUARD_OMITTED_FIELD_V1__';

const STANDARD_TOOL_KEYS = new Set([
  'name',
  'title',
  'description',
  'inputSchema',
  'outputSchema',
  'annotations',
  '_meta',
]);

export type CanonicalizationErrorCode =
  | 'NFC_KEY_COLLISION'
  | 'MAX_DEPTH_EXCEEDED'
  | 'NON_FINITE_NUMBER'
  | 'UNSUPPORTED_TYPE'
  | 'DUPLICATE_TOOL_NAME';

export class CanonicalizationError extends Error {
  public readonly code: CanonicalizationErrorCode;
  public readonly path: string;

  constructor(code: CanonicalizationErrorCode, message: string, path = '$') {
    super(message);
    this.name = 'CanonicalizationError';
    this.code = code;
    this.path = path;
  }
}

export interface HiddenCharMatch {
  path: string;
  codePoints: string[];
}

export interface CanonicalizeOptions {
  maxDepth?: number;
}

export interface CanonicalizationResult {
  canonicalJson: string;
  sha256: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
  titleSha256?: string;
  outputSchemaSha256?: string;
  annotationsSha256?: string;
  metaSha256?: string;
  extensionsSha256?: string;
  hiddenCharsDetected: HiddenCharMatch[];
  wasNfcNormalized: boolean;
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function inspectAndNormalizeString(
  value: string,
  path: string,
  allowEmoji: boolean,
  hiddenChars: HiddenCharMatch[],
  nfcState: { changed: boolean },
): string {
  const codePoints = findRawHiddenCodePoints(value, allowEmoji);
  if (codePoints.length > 0) {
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
  depth = 0,
  maxDepth = MAX_CANONICAL_DEPTH,
): unknown {
  if (depth > maxDepth) {
    throw new CanonicalizationError(
      'MAX_DEPTH_EXCEEDED',
      `Canonicalization exceeded maximum nesting depth (${maxDepth}) at ${path}`,
      path,
    );
  }

  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new CanonicalizationError(
        'NON_FINITE_NUMBER',
        `Non-finite number encountered at ${path}`,
        path,
      );
    }
    return value;
  }

  if (typeof value === 'string') {
    const isNameField = path === '$.name';
    return inspectAndNormalizeString(value, path, !isNameField, hiddenChars, nfcState);
  }

  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      canonicalizeArbitraryValue(
        item,
        `${path}[${idx}]`,
        hiddenChars,
        nfcState,
        depth + 1,
        maxDepth,
      ),
    );
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const rawKeys = Object.keys(record);

    const preparedKeys: Array<{ rawKey: string; normalizedKey: string; val: unknown }> = [];
    const seenNormalized = new Set<string>();

    for (const rawKey of rawKeys) {
      const val = record[rawKey];
      if (val === undefined) {
        continue;
      }
      const normalizedKey = inspectAndNormalizeString(
        rawKey,
        `${path}.${rawKey}(key)`,
        false,
        hiddenChars,
        nfcState,
      );
      if (seenNormalized.has(normalizedKey)) {
        throw new CanonicalizationError(
          'NFC_KEY_COLLISION',
          `Duplicate object key after NFC normalization ("${normalizedKey}") at ${path}`,
          path,
        );
      }
      seenNormalized.add(normalizedKey);
      preparedKeys.push({ rawKey, normalizedKey, val });
    }

    preparedKeys.sort((a, b) =>
      a.normalizedKey < b.normalizedKey ? -1 : a.normalizedKey > b.normalizedKey ? 1 : 0,
    );

    const result = Object.create(null) as Record<string, unknown>;
    for (const entry of preparedKeys) {
      const childVal = canonicalizeArbitraryValue(
        entry.val,
        `${path}.${entry.normalizedKey}`,
        hiddenChars,
        nfcState,
        depth + 1,
        maxDepth,
      );
      Object.defineProperty(result, entry.normalizedKey, {
        value: childVal,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return result;
  }

  throw new CanonicalizationError(
    'UNSUPPORTED_TYPE',
    `Unsupported value type (${typeof value}) at ${path}`,
    path,
  );
}

/**
 * Produces a deterministic, key-order-independent canonical JSON representation
 * and SHA-256 digests over the ENTIRE MCP tool object (including MCP 2025-06-18
 * `title`, `outputSchema`, `_meta`, custom extensions, and own `__proto__` keys),
 * preserving the distinction between an omitted `description` and `description: ""`.
 */
export function canonicalizeToolDefinition(
  tool: McpTool,
  options: CanonicalizeOptions = {},
): CanonicalizationResult {
  const maxDepth = options.maxDepth ?? MAX_CANONICAL_DEPTH;
  const hiddenCharsDetected: HiddenCharMatch[] = [];
  const nfcState = { changed: false };

  const canonicalObj = canonicalizeArbitraryValue(
    tool,
    '$',
    hiddenCharsDetected,
    nfcState,
    0,
    maxDepth,
  ) as Record<string, unknown>;

  const canonicalJson = JSON.stringify(canonicalObj);
  const sha256 = sha256Hex(canonicalJson);

  const descriptionSha256 = Object.hasOwn(canonicalObj, 'description')
    ? sha256Hex(JSON.stringify(canonicalObj['description']))
    : sha256Hex(OMITTED_SENTINEL);

  const inputSchemaSha256 = Object.hasOwn(canonicalObj, 'inputSchema')
    ? sha256Hex(JSON.stringify(canonicalObj['inputSchema']))
    : sha256Hex(OMITTED_SENTINEL);

  const titleSha256 = Object.hasOwn(canonicalObj, 'title')
    ? sha256Hex(JSON.stringify(canonicalObj['title']))
    : undefined;

  const outputSchemaSha256 = Object.hasOwn(canonicalObj, 'outputSchema')
    ? sha256Hex(JSON.stringify(canonicalObj['outputSchema']))
    : undefined;

  const annotationsSha256 = Object.hasOwn(canonicalObj, 'annotations')
    ? sha256Hex(JSON.stringify(canonicalObj['annotations']))
    : undefined;

  const metaSha256 = Object.hasOwn(canonicalObj, '_meta')
    ? sha256Hex(JSON.stringify(canonicalObj['_meta']))
    : undefined;

  const extensionKeys = Object.keys(canonicalObj).filter((k) => !STANDARD_TOOL_KEYS.has(k));
  let extensionsSha256: string | undefined;
  if (extensionKeys.length > 0) {
    const extObj = Object.create(null) as Record<string, unknown>;
    for (const k of extensionKeys) {
      Object.defineProperty(extObj, k, {
        value: canonicalObj[k],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    extensionsSha256 = sha256Hex(JSON.stringify(extObj));
  }

  return {
    canonicalJson,
    sha256,
    descriptionSha256,
    inputSchemaSha256,
    ...(titleSha256 !== undefined ? { titleSha256 } : {}),
    ...(outputSchemaSha256 !== undefined ? { outputSchemaSha256 } : {}),
    ...(annotationsSha256 !== undefined ? { annotationsSha256 } : {}),
    ...(metaSha256 !== undefined ? { metaSha256 } : {}),
    ...(extensionsSha256 !== undefined ? { extensionsSha256 } : {}),
    hiddenCharsDetected,
    wasNfcNormalized: nfcState.changed,
  };
}
