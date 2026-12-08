import type { SecurityFinding } from './schemas/findings.js';
import type { McpTool, ToolsCallRequest } from './schemas/mcp.js';
import { redactSecrets, redactSecretsInRecord } from './secretPatterns.js';
import {
  ARMENIAN_SCRIPT_RE,
  CHEROKEE_SCRIPT_RE,
  CONFUSABLE_CHAR_MAP,
  CYRILLIC_SCRIPT_RE,
  GREEK_SCRIPT_RE,
  LATIN_SCRIPT_RE,
  decodeTagCodePointToAscii,
  formatCodePoint,
  isBidiControl,
  isInvisibleOrIgnorable,
  isStrictlyValidEmojiFormatAt,
  isUnicodeTag,
} from './unicodeTables.js';

export const MAX_UNICODE_SCAN_DEPTH = 32;
const MAX_DIAGNOSTIC_CHARS = 512;
const MAX_CODEPOINTS_REPORTED = 32;
const TRUNCATION_SUFFIX = '...[truncated]';

const WORD_TOKEN_RE = /[\p{L}\p{M}]+/gu;

const LATIN_IMPOSTOR_GLYPHS = new Set([
  '\u0131', // ı (dotless i)
  '\u0261', // ɡ (IPA script g)
  '\u0251', // ɑ (IPA script a)
  '\u026A', // ɪ
  '\u0274', // ɴ
  '\u0280', // ʀ
  '\u0299', // ʙ
  '\u01C0', // ǀ
]);

export interface UnicodeScanOptions {
  serverId?: string;
  maxDepth?: number;
}

/**
 * Maps confusable Cyrillic/Greek/Armenian/IPA/Fullwidth/Math characters to their ASCII skeleton.
 */
export function normalizeConfusableText(raw: string): string {
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xff01 && cp <= 0xff5e) {
      out += String.fromCodePoint(cp - 0xfee0);
      continue;
    }
    const mapped = Object.hasOwn(CONFUSABLE_CHAR_MAP, ch) ? CONFUSABLE_CHAR_MAP[ch] : undefined;
    out += mapped ?? ch;
  }
  return out;
}

/**
 * Backwards-compatible alias for identifier confusable folding.
 */
export function normalizeConfusableIdentifier(raw: string): string {
  return normalizeConfusableText(raw.normalize('NFKC'));
}

/**
 * Strips all invisible/ignorable/variation-selector/BiDi chars and converts Unicode Tag
 * characters into inline ASCII so downstream content scanners can inspect obfuscated payloads.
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
    if (isBidiControl(cp) || isInvisibleOrIgnorable(ch, cp)) {
      continue;
    }
    out += ch;
  }
  return out;
}

function detectCharScript(ch: string, cp: number): string | null {
  if ((cp >= 0xff21 && cp <= 0xff3a) || (cp >= 0xff41 && cp <= 0xff5a)) return 'FullwidthLatin';
  if (cp >= 0x1d400 && cp <= 0x1d7ff) return 'MathAlphanumeric';
  if (LATIN_IMPOSTOR_GLYPHS.has(ch)) return 'LatinConfusableGlyph';
  if (LATIN_SCRIPT_RE.test(ch)) return 'Latin';
  if (CYRILLIC_SCRIPT_RE.test(ch)) return 'Cyrillic';
  if (GREEK_SCRIPT_RE.test(ch)) return 'Greek';
  if (ARMENIAN_SCRIPT_RE.test(ch)) return 'Armenian';
  if (CHEROKEE_SCRIPT_RE.test(ch)) return 'Cherokee';
  return null;
}

function detectConfusableProseScript(ch: string): string | null {
  if (LATIN_SCRIPT_RE.test(ch)) return 'Latin';
  if (CYRILLIC_SCRIPT_RE.test(ch)) return 'Cyrillic';
  if (GREEK_SCRIPT_RE.test(ch)) return 'Greek';
  if (ARMENIAN_SCRIPT_RE.test(ch)) return 'Armenian';
  if (CHEROKEE_SCRIPT_RE.test(ch)) return 'Cherokee';
  return null;
}

function truncateDiagnostic(text: string, maxChars = MAX_DIAGNOSTIC_CHARS): string {
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, maxChars - TRUNCATION_SUFFIX.length)}${TRUNCATION_SUFFIX}`;
}

function truncateEvidenceStrings(
  record: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  if (depth > 8) {
    return {};
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(record).slice(0, 32)) {
    const val = record[key];
    if (typeof val === 'string') {
      out[key] = truncateDiagnostic(val);
    } else if (Array.isArray(val)) {
      out[key] = val.slice(0, MAX_CODEPOINTS_REPORTED).map((item) =>
        typeof item === 'string'
          ? truncateDiagnostic(item)
          : typeof item === 'object' && item !== null
            ? truncateEvidenceStrings(item as Record<string, unknown>, depth + 1)
            : item,
      );
    } else if (typeof val === 'object' && val !== null) {
      out[key] = truncateEvidenceStrings(val as Record<string, unknown>, depth + 1);
    } else {
      out[key] = val;
    }
  }
  return out;
}

function finalizeUnicodeFinding(finding: SecurityFinding): SecurityFinding {
  const safeMessage = truncateDiagnostic(redactSecrets(finding.message));
  const safeRevealed =
    finding.revealedText !== undefined
      ? truncateDiagnostic(redactSecrets(finding.revealedText))
      : undefined;
  const safeEvidence =
    finding.evidence !== undefined
      ? truncateEvidenceStrings(redactSecretsInRecord(finding.evidence))
      : undefined;
  const safeCodePoints =
    finding.codePoints !== undefined
      ? finding.codePoints.slice(0, MAX_CODEPOINTS_REPORTED)
      : undefined;

  return {
    ...finding,
    message: safeMessage,
    ...(safeRevealed !== undefined ? { revealedText: safeRevealed } : {}),
    ...(safeCodePoints !== undefined ? { codePoints: safeCodePoints } : {}),
    ...(safeEvidence !== undefined ? { evidence: safeEvidence } : {}),
  };
}

export interface ScanRawStringContext {
  fieldPath: string;
  isIdentifier: boolean;
  allowEmojiZwj: boolean;
  serverId?: string;
  toolName?: string;
}

/**
 * Inspects a single raw string BEFORE NFC normalization for invisible/ignorable characters,
 * variation-selector smuggling, BiDi Trojan Source controls, Unicode Tag Block smuggling,
 * mixed-script identifier homoglyphs, and mixed-script Latin+Cyrillic/Greek prose tokens.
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

    if (isInvisibleOrIgnorable(ch, cp)) {
      if (isStrictlyValidEmojiFormatAt(chars, i, ctx.allowEmojiZwj && !ctx.isIdentifier)) {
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
    findings.push(
      finalizeUnicodeFinding({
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
      }),
    );
  }

  if (bidiCodePoints.size > 0) {
    const cps = Array.from(bidiCodePoints);
    findings.push(
      finalizeUnicodeFinding({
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
      }),
    );
  }

  if (invisibleCodePoints.size > 0) {
    const cps = Array.from(invisibleCodePoints);
    findings.push(
      finalizeUnicodeFinding({
        code: 'UNICODE_INJECTION',
        severity: 'CRITICAL',
        layer: 'layer1_deterministic',
        title: 'Invisible / default-ignorable Unicode character detected',
        message: `Hidden invisible, variation-selector, or filler character(s) (${cps.join(', ')}) detected at ${ctx.fieldPath}.`,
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
      }),
    );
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
            Object.hasOwn(CONFUSABLE_CHAR_MAP, ch) ||
            script === 'FullwidthLatin' ||
            script === 'MathAlphanumeric' ||
            script === 'LatinConfusableGlyph'
          ) {
            nonLatinConfusableCount++;
          }
        }
      }
    }

    const isMixedWithLatin = scriptsFound.has('Latin') && scriptsFound.size > 1;
    const isMultiConfusableScripts = scriptsFound.size > 1;
    const isImpostorGlyphOnly = scriptsFound.has('LatinConfusableGlyph');
    const isAllHomoglyphImpostor =
      !scriptsFound.has('Latin') &&
      nonLatinLetterCount >= 3 &&
      nonLatinConfusableCount === nonLatinLetterCount;

    if (
      isMixedWithLatin ||
      isMultiConfusableScripts ||
      isImpostorGlyphOnly ||
      isAllHomoglyphImpostor
    ) {
      const skeleton = normalizeConfusableIdentifier(raw);
      let annotated = '';
      for (const ch of chars) {
        const cp = ch.codePointAt(0)!;
        const script = detectCharScript(ch, cp);
        if (script !== null && script !== 'Latin') {
          const mapped = Object.hasOwn(CONFUSABLE_CHAR_MAP, ch)
            ? CONFUSABLE_CHAR_MAP[ch]
            : normalizeConfusableIdentifier(ch);
          annotated += `[${formatCodePoint(cp)}->${mapped}]`;
        } else {
          annotated += ch;
        }
      }
      const revealedHomoglyph = `${annotated} (skeleton: ${skeleton})`;
      const cps = Array.from(nonLatinCodePoints);

      findings.push(
        finalizeUnicodeFinding({
          code: 'UNICODE_INJECTION',
          severity: 'CRITICAL',
          layer: 'layer1_deterministic',
          title: 'Confusable homoglyph / mixed-script identifier detected',
          message: `Identifier "${raw}" at ${ctx.fieldPath} mixes confusable scripts (${Array.from(scriptsFound).join(' + ')}) and normalizes to "${skeleton}".`,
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
        }),
      );
    }
  } else if (!ctx.isIdentifier && raw.length > 0) {
    // Check prose strings for mixed-script confusable tokens (Latin + Cyrillic/Greek/Armenian/Cherokee
    // inside the SAME word, e.g. "<ІMPORTANT>" or "ignоre"), without flagging CJK + Latin acronyms.
    const stripped = stripAndRevealHiddenText(raw);
    const mixedWords: string[] = [];
    const mixedCodePoints = new Set<string>();
    const mixedScripts = new Set<string>();

    WORD_TOKEN_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = WORD_TOKEN_RE.exec(stripped)) !== null) {
      const token = match[0];
      let hasLatin = false;
      const tokenOtherScripts = new Set<string>();
      const tokenOtherCps: string[] = [];

      for (const ch of token) {
        const sc = detectConfusableProseScript(ch);
        if (sc === 'Latin') {
          hasLatin = true;
        } else if (sc !== null) {
          tokenOtherScripts.add(sc);
          tokenOtherCps.push(formatCodePoint(ch.codePointAt(0)!));
        }
      }

      if (hasLatin && tokenOtherScripts.size > 0) {
        mixedWords.push(token);
        mixedScripts.add('Latin');
        for (const s of tokenOtherScripts) mixedScripts.add(s);
        for (const cp of tokenOtherCps) mixedCodePoints.add(cp);
      }
    }

    if (mixedWords.length > 0) {
      const cps = Array.from(mixedCodePoints);
      const folded = normalizeConfusableText(stripped.normalize('NFKC'));
      findings.push(
        finalizeUnicodeFinding({
          code: 'UNICODE_INJECTION',
          severity: 'CRITICAL',
          layer: 'layer1_deterministic',
          title: 'Mixed-script homoglyph word detected in text',
          message: `Mixed-script token(s) (${mixedWords.slice(0, 3).join(', ')}) combining ${Array.from(mixedScripts).join(' + ')} detected at ${ctx.fieldPath}.`,
          ...(ctx.serverId !== undefined ? { serverId: ctx.serverId } : {}),
          ...(ctx.toolName !== undefined ? { toolName: ctx.toolName } : {}),
          fieldPath: ctx.fieldPath,
          codePoints: cps,
          revealedText: folded,
          evidence: {
            subtype: 'mixed_script_word',
            fieldPath: ctx.fieldPath,
            mixedWords: mixedWords.slice(0, 10),
            scripts: Array.from(mixedScripts),
            codePoints: cps,
            revealedText: folded,
          },
        }),
      );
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
  depthExceededState: { reported: boolean },
): void {
  if (depth > maxDepth) {
    if (!depthExceededState.reported) {
      depthExceededState.reported = true;
      findings.push(
        finalizeUnicodeFinding({
          code: 'UNICODE_INJECTION',
          severity: 'HIGH',
          layer: 'layer1_deterministic',
          title: 'Unicode scan recursion depth limit exceeded',
          message: `Unicode hygiene scanner exceeded maximum recursion depth (${maxDepth}) at ${path}.`,
          ...(serverId !== undefined ? { serverId } : {}),
          ...(toolName !== undefined ? { toolName } : {}),
          fieldPath: path,
          evidence: {
            subtype: 'max_depth_exceeded',
            maxDepth,
            fieldPath: path,
          },
        }),
      );
    }
    return;
  }

  if (value === null || value === undefined) {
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
        depthExceededState,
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
        depthExceededState,
      );
    }
  }
}

/**
 * Scans an entire MCP tool object (including `name`, `title`, `description`, `inputSchema`,
 * `outputSchema`, `annotations`, `_meta`, custom extensions, and own `__proto__` keys)
 * BEFORE NFC normalization.
 */
export function scanToolUnicode(
  tool: McpTool,
  options: UnicodeScanOptions = {},
): SecurityFinding[] {
  const maxDepth = options.maxDepth ?? MAX_UNICODE_SCAN_DEPTH;
  const findings: SecurityFinding[] = [];
  const depthExceededState = { reported: false };

  const record = tool as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    const val = record[key];
    const fieldPath = `$.${key}`;

    if (key !== 'name') {
      findings.push(
        ...scanRawStringUnicode(key, {
          fieldPath: `${fieldPath}(key)`,
          isIdentifier: true,
          allowEmojiZwj: false,
          ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
          toolName: tool.name,
        }),
      );
    }

    if (key === 'name' && typeof val === 'string') {
      findings.push(
        ...scanRawStringUnicode(val, {
          fieldPath: '$.name',
          isIdentifier: true,
          allowEmojiZwj: false,
          ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
          toolName: tool.name,
        }),
      );
    } else if ((key === 'description' || key === 'title') && typeof val === 'string') {
      findings.push(
        ...scanRawStringUnicode(val, {
          fieldPath,
          isIdentifier: false,
          allowEmojiZwj: true,
          ...(options.serverId !== undefined ? { serverId: options.serverId } : {}),
          toolName: tool.name,
        }),
      );
    } else {
      walkObjectUnicode(
        val,
        fieldPath,
        0,
        maxDepth,
        true,
        options.serverId,
        tool.name,
        findings,
        depthExceededState,
      );
    }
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
  const maxDepth = options.maxDepth ?? MAX_UNICODE_SCAN_DEPTH;
  const params = 'params' in toolCall ? toolCall.params : toolCall;
  const findings: SecurityFinding[] = [];
  const depthExceededState = { reported: false };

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
      depthExceededState,
    );
  }

  return findings;
}
