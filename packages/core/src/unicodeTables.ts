const EXTENDED_PICTOGRAPHIC_RE = /^\p{Extended_Pictographic}$/u;
const DEFAULT_IGNORABLE_RE = /^\p{Default_Ignorable_Code_Point}$/u;

export const LATIN_SCRIPT_RE = /^\p{Script=Latin}$/u;
export const CYRILLIC_SCRIPT_RE = /^\p{Script=Cyrillic}$/u;
export const GREEK_SCRIPT_RE = /^\p{Script=Greek}$/u;
export const ARMENIAN_SCRIPT_RE = /^\p{Script=Armenian}$/u;
export const CHEROKEE_SCRIPT_RE = /^\p{Script=Cherokee}$/u;

/**
 * Comprehensive visual homoglyph map (Cyrillic, Greek, Armenian, IPA/Latin lookalikes,
 * and angle-bracket lookalikes) mapping to ASCII characters.
 */
export const CONFUSABLE_CHAR_MAP: Readonly<Record<string, string>> = {
  // Cyrillic lowercase
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u0454': 'e', // є
  '\u0456': 'i', // і
  '\u0457': 'i', // ї
  '\u0458': 'j', // ј
  '\u043A': 'k', // к
  '\u043E': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0455': 's', // ѕ
  '\u0442': 't', // т
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u04BB': 'h', // һ
  '\u0501': 'd', // ԁ
  '\u051B': 'q', // ԛ
  '\u051D': 'w', // ԝ
  '\u04CF': 'l', // ӏ
  '\u04C0': 'I', // Ӏ
  // Cyrillic uppercase
  '\u0410': 'A', // А
  '\u0412': 'B', // В
  '\u0421': 'C', // С
  '\u0415': 'E', // Е
  '\u041D': 'H', // Н
  '\u0406': 'I', // І
  '\u0407': 'I', // Ї
  '\u0408': 'J', // Ј
  '\u041A': 'K', // К
  '\u041C': 'M', // М
  '\u041E': 'O', // О
  '\u0420': 'P', // Р
  '\u0405': 'S', // Ѕ
  '\u0422': 'T', // Т
  '\u0425': 'X', // Х
  '\u04AE': 'Y', // Ү
  '\u0417': '3', // З
  // Greek lowercase
  '\u03B1': 'a', // α
  '\u03B2': 'b', // β
  '\u03B5': 'e', // ε
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03C2': 's', // ς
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
  '\u057D': 'u', // ս
  // IPA / Latin lookalikes (used in identifier spoofing like read_fıle, ɡet_data)
  '\u0131': 'i', // ı (dotless i)
  '\u0130': 'I', // İ (dotted I)
  '\u0261': 'g', // ɡ (IPA script g)
  '\u0251': 'a', // ɑ (IPA script a)
  '\u026A': 'i', // ɪ
  '\u0274': 'n', // ɴ
  '\u0280': 'r', // ʀ
  '\u0299': 'b', // ʙ
  '\u01C0': 'l', // ǀ
  // Angle bracket confusables (e.g. 〈IMPORTANT〉, ⟨IMPORTANT⟩, ‹IMPORTANT›)
  '\u2039': '<',
  '\u203A': '>',
  '\u2329': '<',
  '\u232A': '>',
  '\u27E8': '<',
  '\u27E9': '>',
  '\u3008': '<',
  '\u3009': '>',
  '\uFE64': '<',
  '\uFE65': '>',
};

export function formatCodePoint(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

export function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

export function decodeTagCodePointToAscii(cp: number): string | null {
  const ascii = cp - 0xe0000;
  if ((ascii >= 0x20 && ascii <= 0x7e) || ascii === 0x09 || ascii === 0x0a || ascii === 0x0d) {
    return String.fromCodePoint(ascii);
  }
  return null;
}

export function isBidiControl(cp: number): boolean {
  return (
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x061c
  );
}

export function isVariationSelector(cp: number): boolean {
  return (
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    (cp >= 0x180b && cp <= 0x180d)
  );
}

export function isInvisibleOrIgnorable(ch: string, cp: number): boolean {
  if (isVariationSelector(cp)) {
    return true;
  }
  if (
    cp === 0x00ad || // Soft Hyphen
    cp === 0x034f || // Combining Grapheme Joiner
    cp === 0x061c || // Arabic Letter Mark
    cp === 0x115f || // Hangul Choseong Filler
    cp === 0x1160 || // Hangul Jungseong Filler
    cp === 0x17b4 || // Khmer Vowel Inherent Aq
    cp === 0x17b5 || // Khmer Vowel Inherent Aa
    cp === 0x180e || // Mongolian Vowel Separator
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0x2800 || // Braille Pattern Blank
    cp === 0x3164 || // Hangul Filler
    cp === 0xfeff || // BOM / ZWNBSP
    cp === 0xffa0 || // Halfwidth Hangul Filler
    (cp >= 0xfff0 && cp <= 0xfff8)
  ) {
    return true;
  }
  return DEFAULT_IGNORABLE_RE.test(ch);
}

function isNonAsciiPictograph(ch: string | undefined): boolean {
  if (!ch) {
    return false;
  }
  const cp = ch.codePointAt(0)!;
  return cp > 0x7f && EXTENDED_PICTOGRAPHIC_RE.test(ch);
}

function isSingleEmojiModifier(cp: number): boolean {
  return cp === 0xfe0e || cp === 0xfe0f || (cp >= 0x1f3fb && cp <= 0x1f3ff);
}

/**
 * Strictly limits emoji formatting exemptions to:
 * - U+FE0E / U+FE0F immediately following a non-ASCII Extended_Pictographic character
 * - U+200D (ZWJ) directly joining two non-ASCII Extended_Pictographic characters
 *   (allowing at most one emoji variation selector / skin-tone modifier on the left pictograph).
 * Never allows U+FE0F or U+200D inside ASCII/Latin words or identifiers.
 */
export function isStrictlyValidEmojiFormatAt(
  chars: readonly string[],
  index: number,
  allowEmoji: boolean,
): boolean {
  if (!allowEmoji) {
    return false;
  }
  const current = chars[index];
  if (!current) {
    return false;
  }
  const cp = current.codePointAt(0)!;

  if (cp === 0xfe0e || cp === 0xfe0f) {
    return index > 0 && isNonAsciiPictograph(chars[index - 1]);
  }

  if (cp === 0x200d) {
    if (index === 0 || index + 1 >= chars.length) {
      return false;
    }
    if (!isNonAsciiPictograph(chars[index + 1])) {
      return false;
    }
    const prev = chars[index - 1]!;
    if (isNonAsciiPictograph(prev)) {
      return true;
    }
    const prevCp = prev.codePointAt(0)!;
    if (isSingleEmojiModifier(prevCp) && index >= 2 && isNonAsciiPictograph(chars[index - 2])) {
      return true;
    }
    return false;
  }

  return false;
}

/**
 * Detects hidden/invisible/BiDi/Tag characters in a raw string BEFORE NFC normalization,
 * honoring the strict emoji exemption when `allowEmoji` is true.
 */
export function findRawHiddenCodePoints(raw: string, allowEmoji: boolean): string[] {
  const chars = Array.from(raw);
  const found = new Set<string>();
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;
    if (isUnicodeTag(cp) || isBidiControl(cp)) {
      found.add(formatCodePoint(cp));
      continue;
    }
    if (isInvisibleOrIgnorable(ch, cp)) {
      if (isStrictlyValidEmojiFormatAt(chars, i, allowEmoji)) {
        continue;
      }
      found.add(formatCodePoint(cp));
    }
  }
  return Array.from(found);
}
