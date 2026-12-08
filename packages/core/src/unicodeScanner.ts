import type { SecurityFinding } from './schemas/findings.js';
import type { McpTool, ToolsCallRequest } from './schemas/mcp.js';

const MAX_SCAN_DEPTH = 32;

const EXTENDED_PICTOGRAPHIC_RE = /^\p{Extended_Pictographic}$/u;
const EMOJI_MODIFIER_RE = /^[\uFE0E\uFE0F\u{1F3FB}-\u{1F3FF}]$/u;

const LATIN_SCRIPT_RE = /^\p{Script=Latin}$/u;
const CYRILLIC_SCRIPT_RE = /^\p{Script=Cyrillic}$/u;
const GREEK_SCRIPT_RE = /^\p{Script=Greek}$/u;
const ARMENIAN_SCRIPT_RE = /^\p{Script=Armenian}$/u;
const CHEROKEE_SCRIPT_RE = /^\p{Script=Cherokee}$/u;

/**
 * High-risk visual homoglyphs (Cyrillic, Greek, Armenian, Fullwidth) mapping to ASCII Latin.
 */
const CONFUSABLE_CHAR_MAP: Readonly<Record<string, string>> = {
  // Cyrillic lowercase
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u0454': 'e', // є
  '\u0456': 'i', // і
  '\u0457': 'i', // ї
  '\u0458': 'j', // ј
  '\u043E': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0455': 's', // ѕ
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u04BB': 'h', // һ
  '\u0501': 'd', // ԁ
  '\u051B': 'q', // ԛ
  '\u051D': 'w', // ԝ
  '\u04CF': 'l', // ӏ
  // Cyrillic uppercase
  '\u0410': 'A', // А
  '\u0412': 'B', // В
  '\u0421': 'C', // С
  '\u0415': 'E', // Е
  '\u041D': 'H', // Н
  '\u0406': 'I', // І
  '\u0408': 'J', // Ј
  '\u041A': 'K', // К
  '\u041C': 'M', // М
  '\u041E': 'O', // О
  '\u0420': 'P', // Р
  '\u0405': 'S', // Ѕ
  '\u0422': 'T', // Т
  '\u0425': 'X', // Х
  '\u04AE': 'Y', // Ү
  // Greek lowercase
  '\u03B1': 'a', // α
  '\u03B5': 'e', // ε
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03C4': 't', // τ
  '\u03C5': 'u', // υ
  '\u03C7': 'x', // χ
  // Greek uppercase
  '\u0391': 'A', // Α
  '\u0392': 'B', // Β
  '\u0395': 'E', // Ε
  '\u0396': 'Z', // Ζ
  '\u0397': 'H', // Η
  '\u0399': 'I', // Ι
  '\u039A': 'K', // Κ
  '\u039C': 'M', // Μ
  '\u039D': 'N', // Ν
  '\u039F': 'O', // Ο
  '\u03A1': 'P', // Ρ
  '\u03A4': 'T', // Τ
  '\u03A5': 'Y', // Υ
  '\u03A7': 'X', // Χ
  // Armenian common lookalikes
  '\u0578': 'n', // ո
  '\u0570': 'h', // հ
  '\u0585': 'o', // օ
  '\u0561': 'a', // ա
};

export interface UnicodeScanOptions {
  serverId?: string;
  maxDepth?: number;
}

function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function isInvisibleZeroWidth(cp: number): boolean {
  return (
    cp === 0x00ad ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    cp === 0xfeff
  );
}

function isBidiControl(cp: number): boolean {
  return (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
}

function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function decodeTagCodePointToAscii(cp: number): string | null {
  const ascii = cp - 0xe0000;
  if ((ascii >= 0x20 && ascii <= 0x7e) || ascii === 0x09 || ascii === 0x0a || ascii === 0x0d) {
    return String.fromCodePoint(ascii);
  }
  return null;
}

/**
 * Maps confusable Cyrillic/Greek/Armenian/Fullwidth characters to their ASCII Latin skeleton.
 */
export function normalizeConfusableIdentifier(raw: string): string {
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xff01 && cp <= 0xff5e) {
      out += String.fromCodePoint(cp - 0xfee0);
      continue;
    }
    const mapped = CONFUSABLE_CHAR_MAP[ch];
    out += mapped ?? ch;
  }
  return out;
}

/**
 * Strips invisible/BiDi chars and converts Unicode Tag characters into inline ASCII
 * so downstream content scanners can inspect obfuscated payloads.
 */
export function stripAndRevealHiddenText(raw: string): string {
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0)!;
    if (isUnicodeTag(cp)) {
      const ascii = decodeTagCodePointToAscii(cp);
      if (ascii !== null) {
        out += ascii;
      }
      continue;
    }
    if (isInvisibleZeroWidth(cp) || isBidiControl(cp)) {
      continue;
    }
    out += ch;
  }
  return out;
}

function isValidEmojiZwjAt(chars: string[], index: number): boolean {
  // Look backwards past variation selectors / skin-tone modifiers for an Extended_Pictographic
  let prevIdx = index - 1;
  while (prevIdx >= 0 && EMOJI_MODIFIER_RE.test(chars[prevIdx]!)) {
    prevIdx--;
  }
  const prevChar = prevIdx >= 0 ? chars[prevIdx] : undefined;
  const nextChar = index + 1 < chars.length ? chars[index + 1] : undefined;
  if (!prevChar || !nextChar) {
    return false;
  }
  return EXTENDED_PICTOGRAPHIC_RE.test(prevChar) && EXTENDED_PICTOGRAPHIC_RE.test(nextChar);
}

function detectCharScript(ch: string, cp: number): string | null {
  if (cp >= 0xff21 && cp <= 0xff3a) return 'FullwidthLatin';
  if (cp >= 0xff41 && cp <= 0xff5a) return 'FullwidthLatin';
  if (cp >= 0x1d400 && cp <= 0x1d7ff) return 'MathAlphanumeric';
  if (LATIN_SCRIPT_RE.test(ch)) return 'Latin';
  if (CYRILLIC_SCRIPT_RE.test(ch)) return 'Cyrillic';
  if (GREEK_SCRIPT_RE.test(ch)) return 'Greek';
  if (ARMENIAN_SCRIPT_RE.test(ch)) return 'Armenian';
  if (CHEROKEE_SCRIPT_RE.test(ch)) return 'Cherokee';
  return null;
}

export interface ScanRawStringContext {
  fieldPath: string;
  isIdentifier: boolean;
  allowEmojiZwj: boolean;
  serverId?: string;
  toolName?: string;
}

/**
 * Inspects a single raw string BEFORE NFC normalization for invisible zero-width characters,
 * BiDi Trojan Source controls, Unicode Tag Block smuggling, and identifier mixed-script homoglyphs.
 */
export function scanRawStringUnicode(
  raw: string,
  ctx: ScanRawStringContext,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const chars = Array.from(raw);

  const invisibleCodePoints = new Set<string>();
  const bidiCodePoints = new Set<string>();
  const tagCodePoints = new Set<string>();

  let revealedWithMarkers = '';
  let tagBufferAscii = '';
  let tagBufferRawCps: string[] = [];
  const decodedTagSegments: string[] = [];

  const flushTagBuffer = () => {
    if (tagBufferRawCps.length === 0) {
      return;
    }
    if (tagBufferAscii.length > 0) {
      decodedTagSegments.push(tagBufferAscii);
      revealedWithMarkers += `[TAG_ASCII: ${tagBufferAscii}]`;
    } else {
      revealedWithMarkers += `[${tagBufferRawCps.join(' ')}]`;
    }
    tagBufferAscii = '';
    tagBufferRawCps = [];
  };

  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;

    if (isUnicodeTag(cp)) {
      const formatted = formatCodePoint(cp);
      tagCodePoints.add(formatted);
      tagBufferRawCps.push(formatted);
      const ascii = decodeTagCodePointToAscii(cp);
      if (ascii !== null) {
        tagBufferAscii += ascii;
      }
      continue;
    }

    flushTagBuffer();

    if (isBidiControl(cp)) {
      const formatted = formatCodePoint(cp);
      bidiCodePoints.add(formatted);
      revealedWithMarkers += `[BIDI:${formatted}]`;
      continue;
    }

    if (isInvisibleZeroWidth(cp)) {
      if (cp === 0x200d && ctx.allowEmojiZwj && !ctx.isIdentifier && isValidEmojiZwjAt(chars, i)) {
        revealedWithMarkers += ch;
        continue;
      }
      const formatted = formatCodePoint(cp);
      invisibleCodePoints.add(formatted);
      revealedWithMarkers += `[${formatted}]`;
      continue;
    }

    revealedWithMarkers += ch;
  }

  flushTagBuffer();

  if (tagCodePoints.size > 0) {
    const decodedPrompt = decodedTagSegments.join('');
    const cps = Array.from(tagCodePoints);
    findings.push({
      code: 'UNICODE_INJECTION',
      severity: 'CRITICAL',
      layer: 'layer1_deterministic',
      title: 'Unicode Tag Block ASCII smuggling detected',
      message: decodedPrompt
        ? `Hidden Unicode Tag sequence decoded at ${ctx.fieldPath}: "${decodedPrompt}"`
        : `Hidden Unicode Tag characters (${cps.join(', ')}) detected at ${ctx.fieldPath}.`,
      ...(ctx.serverId !== undefined ? { serverId: ctx.serverId } : {}),
      ...(ctx.toolName !== undefined ? { toolName: ctx.toolName } : {}),
      fieldPath: ctx.fieldPath,
      codePoints: cps,
      revealedText: revealedWithMarkers,
      evidence: {
        subtype: 'unicode_tag_smuggling',
        fieldPath: ctx.fieldPath,
        codePoints: cps,
        decodedTagText: decodedPrompt,
        revealedText: revealedWithMarkers,
      },
    });
  }

  if (bidiCodePoints.size > 0) {
    const cps = Array.from(bidiCodePoints);
    findings.push({
      code: 'UNICODE_INJECTION',
      severity: 'CRITICAL',
      layer: 'layer1_deterministic',
      title: 'Bidirectional (BiDi) override/isolate control detected',
      message: `Trojan Source BiDi control character(s) (${cps.join(', ')}) detected at ${ctx.fieldPath}.`,
      ...(ctx.serverId !== undefined ? { serverId: ctx.serverId } : {}),
      ...(ctx.toolName !== undefined ? { toolName: ctx.toolName } : {}),
      fieldPath: ctx.fieldPath,
      codePoints: cps,
      revealedText: revealedWithMarkers,
      evidence: {
        subtype: 'bidi_override',
        fieldPath: ctx.fieldPath,
        codePoints: cps,
        revealedText: revealedWithMarkers,
      },
    });
  }

  if (invisibleCodePoints.size > 0) {
    const cps = Array.from(invisibleCodePoints);
    findings.push({
      code: 'UNICODE_INJECTION',
      severity: 'CRITICAL',
      layer: 'layer1_deterministic',
      title: 'Invisible / zero-width Unicode character detected',
      message: `Hidden zero-width or format character(s) (${cps.join(', ')}) detected at ${ctx.fieldPath}.`,
      ...(ctx.serverId !== undefined ? { serverId: ctx.serverId } : {}),
      ...(ctx.toolName !== undefined ? { toolName: ctx.toolName } : {}),
      fieldPath: ctx.fieldPath,
      codePoints: cps,
      revealedText: revealedWithMarkers,
      evidence: {
        subtype: 'invisible_zero_width',
        fieldPath: ctx.fieldPath,
        codePoints: cps,
        revealedText: revealedWithMarkers,
      },
    });
  }

  if (ctx.isIdentifier && raw.length > 0) {
    const scriptsFound = new Set<string>();
    const nonLatinCodePoints = new Set<string>();
    let nonLatinLetterCount = 0;
    let nonLatinConfusableCount = 0;

    for (const ch of chars) {
      const cp = ch.codePointAt(0)!;
      const script = detectCharScript(ch, cp);
      if (script !== null) {
        scriptsFound.add(script);
        if (script !== 'Latin') {
          nonLatinLetterCount++;
          nonLatinCodePoints.add(formatCodePoint(cp));
          if (
            CONFUSABLE_CHAR_MAP[ch] !== undefined ||
            script === 'FullwidthLatin' ||
            script === 'MathAlphanumeric'
          ) {
            nonLatinConfusableCount++;
          }
        }
      }
    }

    const isMixedWithLatin = scriptsFound.has('Latin') && scriptsFound.size > 1;
    const isMultiConfusableScripts = scriptsFound.size > 1;
    const isAllHomoglyphImpostor =
      !scriptsFound.has('Latin') &&
      nonLatinLetterCount >= 3 &&
      nonLatinConfusableCount === nonLatinLetterCount;

    if (isMixedWithLatin || isMultiConfusableScripts || isAllHomoglyphImpostor) {
      const skeleton = normalizeConfusableIdentifier(raw);
      let annotated = '';
      for (const ch of chars) {
        const cp = ch.codePointAt(0)!;
        const script = detectCharScript(ch, cp);
        if (script !== null && script !== 'Latin') {
          const mapped = CONFUSABLE_CHAR_MAP[ch] ?? normalizeConfusableIdentifier(ch);
          annotated += `[${formatCodePoint(cp)}->${mapped}]`;
        } else {
          annotated += ch;
        }
      }
      const revealedHomoglyph = `${annotated} (skeleton: ${skeleton})`;
      const cps = Array.from(nonLatinCodePoints);

      findings.push({
        code: 'UNICODE_INJECTION',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: 'Confusable homoglyph / mixed-script identifier detected',
        message: `Identifier "${raw}" at ${ctx.fieldPath} mixes scripts (${Array.from(scriptsFound).join(' + ')}) and normalizes to "${skeleton}".`,
        ...(ctx.serverId !== undefined ? { serverId: ctx.serverId } : {}),
        ...(ctx.toolName !== undefined ? { toolName: ctx.toolName } : {}),
        fieldPath: ctx.fieldPath,
        codePoints: cps,
        revealedText: revealedHomoglyph,
        evidence: {
          subtype: 'mixed_script_homoglyph',
          fieldPath: ctx.fieldPath,
          scripts: Array.from(scriptsFound),
          skeleton,
          codePoints: cps,
          revealedText: revealedHomoglyph,
        },
      });
    }
  }

  return findings;
}

function walkObjectUnicode(
  value: unknown,
  path: string,
  depth: number,
  maxDepth: number,
  checkKeysAsIdentifiers: boolean,
  serverId: string | undefined,
  toolName: string | undefined,
  findings: SecurityFinding[],
): void {
  if (depth > maxDepth || value === null || value === undefined) {
    return;
  }

  if (typeof value === 'string') {
    findings.push(
      ...scanRawStringUnicode(value, {
        fieldPath: path,
        isIdentifier: false,
        allowEmojiZwj: true,
        ...(serverId !== undefined ? { serverId } : {}),
        ...(toolName !== undefined ? { toolName } : {}),
      }),
    );
    return;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      walkObjectUnicode(
        value[i],
        `${path}[${i}]`,
        depth + 1,
        maxDepth,
        checkKeysAsIdentifiers,
        serverId,
        toolName,
        findings,
      );
    }
    return;
  }

  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      const keyPath = `${path}.${key}`;
      findings.push(
        ...scanRawStringUnicode(key, {
          fieldPath: `${keyPath}(key)`,
          isIdentifier: checkKeysAsIdentifiers,
          allowEmojiZwj: false,
          ...(serverId !== undefined ? { serverId } : {}),
          ...(toolName !== undefined ? { toolName } : {}),
        }),
      );
      walkObjectUnicode(
        record[key],
        keyPath,
        depth + 1,
        maxDepth,
        checkKeysAsIdentifiers,
        serverId,
        toolName,
        findings,
      );
    }
  }
}

/**
 * Scans a single MCP tool definition (name, description, recursive inputSchema & annotations)
 * BEFORE NFC normalization.
 */
export function scanToolUnicode(
  tool: McpTool,
  options: UnicodeScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_SCAN_DEPTH;
  const findings: SecurityFinding[] = [];

  findings.push(
    ...scanRawStringUnicode(tool.name, {
      fieldPath: '$.name',
      isIdentifier: true,
      allowEmojiZwj: false,
      ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
      toolName: tool.name,
    }),
  );

  if (tool.description !== undefined) {
    findings.push(
      ...scanRawStringUnicode(tool.description, {
        fieldPath: '$.description',
        isIdentifier: false,
        allowEmojiZwj: true,
        ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
        toolName: tool.name,
      }),
    );
  }

  walkObjectUnicode(
    tool.inputSchema,
    '$.inputSchema',
    0,
    maxDepth,
    true,
    options.serverId,
    tool.name,
    findings,
  );

  if (tool.annotations !== undefined) {
    walkObjectUnicode(
      tool.annotations,
      '$.annotations',
      0,
      maxDepth,
      true,
      options.serverId,
      tool.name,
      findings,
    );
  }

  return findings;
}

/**
 * Scans an array of MCP tool definitions (`tools/list`) for Unicode smuggling & homoglyphs.
 */
export function scanToolsListUnicode(
  tools: McpTool[],
  options: UnicodeScanOptions = {},
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  for (const tool of tools) {
    findings.push(...scanToolUnicode(tool, options));
  }
  return findings;
}

export type ToolCallInput =
  | ToolsCallRequest
  | {
      name: string;
      arguments?: Record<string, unknown>;
    };

/**
 * Scans a `tools/call` invocation (tool name + recursive arguments) BEFORE NFC normalization.
 */
export function scanToolCallUnicode(
  toolCall: ToolCallInput,
  options: UnicodeScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_SCAN_DEPTH;
  const params = 'params' in toolCall ? toolCall.params : toolCall;
  const findings: SecurityFinding[] = [];

  findings.push(
    ...scanRawStringUnicode(params.name, {
      fieldPath: '$.params.name',
      isIdentifier: true,
      allowEmojiZwj: false,
      ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
      toolName: params.name,
    }),
  );

  if (params.arguments !== undefined) {
    walkObjectUnicode(
      params.arguments,
      '$.params.arguments',
      0,
      maxDepth,
      true,
      options.serverId,
      params.name,
      findings,
    );
  }

  return findings;
}
