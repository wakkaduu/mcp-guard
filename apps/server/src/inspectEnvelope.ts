/**
 * `POST /api/inspect` request decoding.
 *
 * Accepts either the raw JSON request (`{ serverId, payload, ... }`) or a WAF-safe envelope
 * `{ encodedPayload: "<base64 of the UTF-8 JSON request>" }`. The envelope exists because edge
 * WAFs (e.g. Render's Cloudflare front door) reject attack specimens such as path traversal or
 * shell injection in plain request bodies before MCP-Guard can inspect them.
 */

const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type InspectBodyResult =
  | { ok: true; body: Record<string, unknown>; encoded: boolean }
  | { ok: false; status: 400 | 413; error: string; maxBytes?: number };

type ParsedObject = { ok: true; value: Record<string, unknown> } | { ok: false; json: boolean };

function parseObject(text: string): ParsedObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    return { ok: false, json: false };
  }
  return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
    ? { ok: true, value: parsed as Record<string, unknown> }
    : { ok: false, json: true };
}

/**
 * Parses the (already size-bounded) request text. For an envelope, the decoded UTF-8 JSON is
 * held to the same `maxBytes` cap before it is parsed.
 */
export function decodeInspectBody(text: string, maxBytes: number): InspectBodyResult {
  const parsedOuter = parseObject(text);
  if (!parsedOuter.ok) {
    return parsedOuter.json
      ? { ok: false, status: 400, error: 'Expected JSON object with { payload, ... }' }
      : { ok: false, status: 400, error: 'Invalid JSON request body' };
  }
  const outer = parsedOuter.value;

  if (!Object.hasOwn(outer, 'encodedPayload')) {
    return { ok: true, body: outer, encoded: false };
  }

  const encoded = outer['encodedPayload'];
  if (typeof encoded !== 'string') {
    return { ok: false, status: 400, error: 'Invalid encodedPayload: expected a base64 string' };
  }
  if (Object.keys(outer).length !== 1) {
    return {
      ok: false,
      status: 400,
      error: 'encodedPayload must be the only property of the request envelope',
    };
  }
  if (!STRICT_BASE64.test(encoded)) {
    return { ok: false, status: 400, error: 'Invalid encodedPayload: not valid base64' };
  }

  // Exact decoded size from the base64 length, checked before allocating the buffer.
  const padding = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  const decodedBytes = (encoded.length / 4) * 3 - padding;
  if (decodedBytes > maxBytes) {
    return { ok: false, status: 413, error: 'Payload Too Large', maxBytes };
  }

  let decodedText: string;
  try {
    decodedText = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(encoded, 'base64'));
  } catch {
    return { ok: false, status: 400, error: 'Invalid encodedPayload: not valid UTF-8' };
  }
  if (Buffer.byteLength(decodedText, 'utf8') > maxBytes) {
    return { ok: false, status: 413, error: 'Payload Too Large', maxBytes };
  }

  const parsedInner = parseObject(decodedText);
  if (!parsedInner.ok) {
    return {
      ok: false,
      status: 400,
      error: 'Invalid encodedPayload: expected base64 of a JSON object with { payload, ... }',
    };
  }
  const inner = parsedInner.value;
  if (Object.hasOwn(inner, 'encodedPayload')) {
    return { ok: false, status: 400, error: 'Nested encodedPayload envelopes are not allowed' };
  }
  return { ok: true, body: inner, encoded: true };
}
