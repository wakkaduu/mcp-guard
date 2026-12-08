import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Readable } from 'node:stream';

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 15_000;

export class SsrfBlockedError extends Error {
  public readonly statusCode = 403;
  public readonly code = 'SSRF_BLOCKED';

  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

export interface LookupAddress {
  address: string;
  family: number;
}

export type DnsLookupAllFn = (hostname: string) => Promise<readonly LookupAddress[]>;

export interface ValidateUpstreamUrlOptions {
  allowLocalhost?: boolean;
  lookupAll?: DnsLookupAllFn;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) {
      return null;
    }
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function validateIpv4Octets(
  octets: readonly [number, number, number, number],
  allowLocalhost: boolean,
  displayIp: string,
): void {
  const [o1, o2, o3] = octets;

  // 127.0.0.0/8 loopback
  if (o1 === 127) {
    if (allowLocalhost) {
      return;
    }
    throw new SsrfBlockedError(`Loopback IPv4 address blocked (${displayIp})`);
  }

  // 0.0.0.0/8 unspecified / "this" host
  if (o1 === 0) {
    throw new SsrfBlockedError(`Unspecified 0.0.0.0/8 IPv4 address blocked (${displayIp})`);
  }

  // 169.254.0.0/16 link-local & cloud metadata (AWS/GCP/Azure 169.254.169.254) — ALWAYS blocked
  if (o1 === 169 && o2 === 254) {
    throw new SsrfBlockedError(
      `Link-local / cloud metadata address 169.254.0.0/16 blocked (${displayIp})`,
    );
  }

  // RFC1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  if (o1 === 10) {
    throw new SsrfBlockedError(`Private RFC1918 10.0.0.0/8 address blocked (${displayIp})`);
  }
  if (o1 === 172 && o2 >= 16 && o2 <= 31) {
    throw new SsrfBlockedError(`Private RFC1918 172.16.0.0/12 address blocked (${displayIp})`);
  }
  if (o1 === 192 && o2 === 168) {
    throw new SsrfBlockedError(`Private RFC1918 192.168.0.0/16 address blocked (${displayIp})`);
  }

  // IETF Protocol Assignments 192.0.0.0/24 (RFC 6890)
  if (o1 === 192 && o2 === 0 && o3 === 0) {
    throw new SsrfBlockedError(`Reserved 192.0.0.0/24 address blocked (${displayIp})`);
  }

  // Carrier-grade NAT 100.64.0.0/10
  if (o1 === 100 && o2 >= 64 && o2 <= 127) {
    throw new SsrfBlockedError(`Shared CGNAT 100.64.0.0/10 address blocked (${displayIp})`);
  }

  // Benchmark 198.18.0.0/15, Multicast 224.0.0.0/4, Reserved 240.0.0.0/4
  if ((o1 === 198 && (o2 === 18 || o2 === 19)) || o1 >= 224) {
    throw new SsrfBlockedError(`Reserved or multicast IPv4 address blocked (${displayIp})`);
  }
}

function parseIpv6ToWords(rawIpv6: string): number[] | null {
  let working = rawIpv6.toLowerCase();
  const zoneIdx = working.indexOf('%');
  if (zoneIdx !== -1) {
    working = working.slice(0, zoneIdx);
  }

  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.includes('.')) {
    const ipv4Tail = working.slice(lastColon + 1);
    const octets = parseIpv4Octets(ipv4Tail);
    if (!octets) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSide = (side: string): number[] | null => {
    if (side.length === 0) {
      return [];
    }
    const tokens = side.split(':');
    const words: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) {
        return null;
      }
      words.push(Number.parseInt(tok, 16));
    }
    return words;
  };

  if (doubleColonParts.length === 1) {
    const words = parseSide(doubleColonParts[0]!);
    return words && words.length === 8 ? words : null;
  }

  const left = parseSide(doubleColonParts[0]!);
  const right = parseSide(doubleColonParts[1]!);
  if (!left || !right || left.length + right.length >= 8) {
    return null;
  }

  const zeroCount = 8 - (left.length + right.length);
  return [...left, ...new Array<number>(zeroCount).fill(0), ...right];
}

export function validateIpAddress(ip: string, allowLocalhost: boolean): void {
  const unbracketed =
    ip.startsWith('[') && ip.endsWith(']') ? ip.slice(1, -1) : ip;
  const zoneStripped = unbracketed.includes('%')
    ? unbracketed.slice(0, unbracketed.indexOf('%'))
    : unbracketed;

  const ipVersion = net.isIP(zoneStripped);
  if (ipVersion === 4) {
    const octets = parseIpv4Octets(zoneStripped);
    if (!octets) {
      throw new SsrfBlockedError(`Invalid IPv4 address: ${ip}`);
    }
    validateIpv4Octets(octets, allowLocalhost, ip);
    return;
  }

  if (ipVersion === 6) {
    const words = parseIpv6ToWords(zoneStripped);
    if (!words || words.length !== 8) {
      throw new SsrfBlockedError(`Invalid IPv6 address: ${ip}`);
    }

    const [w0, w1, w2, w3, w4, w5, w6, w7] = words as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];

    const firstFiveZero = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0;

    // Unspecified ::
    if (firstFiveZero && w5 === 0 && w6 === 0 && w7 === 0) {
      throw new SsrfBlockedError('Unspecified IPv6 address (::) blocked');
    }

    // Loopback ::1
    if (firstFiveZero && w5 === 0 && w6 === 0 && w7 === 1) {
      if (allowLocalhost) {
        return;
      }
      throw new SsrfBlockedError('Loopback IPv6 address (::1) blocked');
    }

    // Teredo tunneling 2001::/32 (can encapsulate arbitrary IPv4)
    if (w0 === 0x2001 && w1 === 0x0000) {
      throw new SsrfBlockedError(`Teredo IPv6 address 2001::/32 blocked (${ip})`);
    }

    // Local-use NAT64 64:ff9b:1::/48 (RFC 8215)
    if (w0 === 0x0064 && w1 === 0xff9b && w2 === 0x0001) {
      throw new SsrfBlockedError(`Local-use NAT64 IPv6 address 64:ff9b:1::/48 blocked (${ip})`);
    }

    // IPv4-mapped IPv6 (::ffff:0:0/96), IPv4-compatible IPv6 (::/96), or Well-Known NAT64 (64:ff9b::/96)
    const isIpv4Mapped = firstFiveZero && w5 === 0xffff;
    const isIpv4Compatible = firstFiveZero && w5 === 0;
    const isNat64 =
      w0 === 0x0064 && w1 === 0xff9b && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0;

    if (isIpv4Mapped || isIpv4Compatible || isNat64) {
      const embeddedOctets: [number, number, number, number] = [
        (w6 >> 8) & 0xff,
        w6 & 0xff,
        (w7 >> 8) & 0xff,
        w7 & 0xff,
      ];
      validateIpv4Octets(embeddedOctets, allowLocalhost, ip);
      return;
    }

    // 6to4 (2002::/16) embeds IPv4 in w1:w2
    if (w0 === 0x2002) {
      const embedded6to4: [number, number, number, number] = [
        (w1 >> 8) & 0xff,
        w1 & 0xff,
        (w2 >> 8) & 0xff,
        w2 & 0xff,
      ];
      validateIpv4Octets(embedded6to4, allowLocalhost, ip);
      return;
    }

    // Link-local fe80::/10
    if ((w0 & 0xffc0) === 0xfe80) {
      throw new SsrfBlockedError(`Link-local IPv6 address fe80::/10 blocked (${ip})`);
    }

    // Unique local fc00::/7 (fc00:: and fd00::)
    if ((w0 & 0xfe00) === 0xfc00) {
      throw new SsrfBlockedError(`Unique-local IPv6 address fc00::/7 blocked (${ip})`);
    }

    // Multicast ff00::/8
    if ((w0 & 0xff00) === 0xff00) {
      throw new SsrfBlockedError(`Multicast IPv6 address ff00::/8 blocked (${ip})`);
    }

    return;
  }

  throw new SsrfBlockedError(`Unrecognized IP literal: ${ip}`);
}

const defaultLookupAll: DnsLookupAllFn = async (hostname: string) => {
  return await dns.lookup(hostname, { all: true, verbatim: true });
};

function parseAndCheckScheme(rawUrl: string, allowLocalhost: boolean): {
  parsed: URL;
  rawHost: string;
  isIpLiteral: boolean;
} {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`Invalid upstream URL: "${rawUrl}"`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfBlockedError(
      `Unsupported upstream URL scheme "${parsed.protocol}" (only http: and https: are permitted)`,
    );
  }

  if (!parsed.hostname) {
    throw new SsrfBlockedError('Upstream URL is missing a hostname');
  }

  const rawHost =
    parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname;

  const lowerHost = rawHost.toLowerCase();
  if ((lowerHost === 'localhost' || lowerHost.endsWith('.localhost')) && !allowLocalhost) {
    throw new SsrfBlockedError(`Loopback hostname "${rawHost}" is blocked`);
  }

  const zoneStrippedHost = rawHost.includes('%')
    ? rawHost.slice(0, rawHost.indexOf('%'))
    : rawHost;

  const isIpLiteral = net.isIP(zoneStrippedHost) !== 0;
  if (isIpLiteral) {
    validateIpAddress(rawHost, allowLocalhost);
  }

  return { parsed, rawHost, isIpLiteral };
}

/**
 * Validates an upstream target URL against SSRF vectors (scheme, IP literal, and DNS resolution).
 */
export async function validateUpstreamUrl(
  rawUrl: string,
  options: ValidateUpstreamUrlOptions = {},
): Promise<URL> {
  const allowLocalhost = options.allowLocalhost ?? false;
  const lookupAll = options.lookupAll ?? defaultLookupAll;
  const { parsed, rawHost, isIpLiteral } = parseAndCheckScheme(rawUrl, allowLocalhost);

  if (isIpLiteral) {
    return parsed;
  }

  let resolved: readonly LookupAddress[];
  try {
    resolved = await lookupAll(rawHost);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new SsrfBlockedError(`DNS resolution failed for "${rawHost}": ${msg}`);
  }

  if (!resolved || resolved.length === 0) {
    throw new SsrfBlockedError(`DNS resolution returned no addresses for "${rawHost}"`);
  }

  for (const entry of resolved) {
    validateIpAddress(entry.address, allowLocalhost);
  }

  return parsed;
}

export interface SafeFetchOptions extends ValidateUpstreamUrlOptions {
  method: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

function createSsrfSafeLookup(
  allowLocalhost: boolean,
  lookupAll: DnsLookupAllFn,
): http.RequestOptions['lookup'] {
  return (hostname, options, callback) => {
    const rawHost =
      hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
    const zoneStripped = rawHost.includes('%')
      ? rawHost.slice(0, rawHost.indexOf('%'))
      : rawHost;

    const deliver = (addresses: readonly LookupAddress[]) => {
      try {
        if (!addresses || addresses.length === 0) {
          throw new SsrfBlockedError(`DNS resolution returned no addresses for "${rawHost}"`);
        }
        for (const entry of addresses) {
          validateIpAddress(entry.address, allowLocalhost);
        }
        if (options && typeof options === 'object' && options.all) {
          const cbAll = callback as unknown as (
            err: NodeJS.ErrnoException | null,
            addresses: LookupAddress[],
          ) => void;
          cbAll(
            null,
            addresses.map((a) => ({ address: a.address, family: a.family })),
          );
        } else {
          const first = addresses[0]!;
          callback(null, first.address, first.family);
        }
      } catch (err) {
        callback(err as NodeJS.ErrnoException, '', 0);
      }
    };

    const ipVer = net.isIP(zoneStripped);
    if (ipVer !== 0) {
      deliver([{ address: rawHost, family: ipVer }]);
      return;
    }

    lookupAll(rawHost)
      .then((addresses) => deliver(addresses))
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        callback(
          new SsrfBlockedError(`DNS resolution failed for "${rawHost}": ${msg}`) as unknown as NodeJS.ErrnoException,
          '',
          0,
        );
      });
  };
}

/**
 * Executes an upstream HTTP(S) request via `node:http` / `node:https` with a connect-time
 * custom `lookup` validating every resolved IP via `validateIpAddress` (defeating DNS
 * rebinding TOCTOU). Blocks 3xx redirects and applies `timeoutMs` strictly to connect +
 * response headers (never cutting off long-lived SSE bodies).
 */
export async function fetchUpstreamSafe(
  rawUrl: string,
  options: SafeFetchOptions,
): Promise<{ response: Response; targetUrl: URL }> {
  const allowLocalhost = options.allowLocalhost ?? false;
  const lookupAll = options.lookupAll ?? defaultLookupAll;
  const timeoutMs = options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const { parsed: targetUrl } = parseAndCheckScheme(rawUrl, allowLocalhost);

  const transport = targetUrl.protocol === 'https:' ? https : http;
  const safeLookup = createSsrfSafeLookup(allowLocalhost, lookupAll);

  const response = await new Promise<Response>((resolve, reject) => {
    let settled = false;

    const req = transport.request(
      targetUrl,
      {
        method: options.method,
        headers: options.headers,
        lookup: safeLookup,
      },
      (res) => {
        clearTimeout(headerTimer);
        options.signal?.removeEventListener('abort', onAbort);

        const status = res.statusCode ?? 502;
        if (status >= 300 && status < 400) {
          res.resume();
          res.destroy();
          if (!settled) {
            settled = true;
            reject(
              new SsrfBlockedError(
                `Upstream HTTP ${status} redirect from "${targetUrl.origin}" blocked by SSRF guard`,
              ),
            );
          }
          return;
        }

        const headers = new Headers();
        for (const [key, val] of Object.entries(res.headers)) {
          if (val === undefined) continue;
          if (Array.isArray(val)) {
            for (const v of val) {
              headers.append(key, v);
            }
          } else {
            headers.set(key, val);
          }
        }

        const isNullBodyStatus = status === 204 || status === 205 || status === 304;
        const body = isNullBodyStatus
          ? null
          : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>);

        if (isNullBodyStatus) {
          res.resume();
        }

        if (!settled) {
          settled = true;
          resolve(new Response(body, { status, headers }));
        }
      },
    );

    const headerTimer = setTimeout(() => {
      if (!settled) {
        settled = true;
        req.destroy(new Error(`Upstream connect/headers timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    headerTimer.unref?.();

    const onAbort = () => {
      clearTimeout(headerTimer);
      req.destroy(new Error('Upstream request aborted by client'));
    };

    if (options.signal) {
      if (options.signal.aborted) {
        onAbort();
        settled = true;
        reject(new Error('Upstream request aborted by client'));
        return;
      }
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    req.once('error', (err) => {
      clearTimeout(headerTimer);
      options.signal?.removeEventListener('abort', onAbort);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });

  return { response, targetUrl };
}
