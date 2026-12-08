export const DEFAULT_MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MB
export const DEFAULT_MAX_UPSTREAM_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

export type BoundedBodyResult =
  | { ok: true; text: string; byteLength: number }
  | { ok: false; status: 413; maxBytes: number };

/**
 * Streams a Web `Request` or `Response` body while enforcing a hard byte ceiling
 * (independent of `Content-Length` spoofing or chunked transfer encoding).
 */
export async function readBoundedBodyText(
  source: Request | Response,
  maxBytes = DEFAULT_MAX_REQUEST_BODY_BYTES,
): Promise<BoundedBodyResult> {
  const contentLengthHeader = source.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await source.body?.cancel();
      } catch {
        // Ignore cancel failure
      }
      return { ok: false, status: 413, maxBytes };
    }
  }

  if (!source.body) {
    return { ok: true, text: '', byteLength: 0 };
  }

  const reader = source.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancel failure
        }
        return { ok: false, status: 413, maxBytes };
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore if already released
    }
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8').decode(merged);
  return { ok: true, text, byteLength: totalBytes };
}
