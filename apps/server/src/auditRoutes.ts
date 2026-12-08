import { timingSafeEqual } from 'node:crypto';
import type { AuditLogStore } from '@mcp-guard/core';
import { Hono } from 'hono';

export const DEFAULT_AUDIT_HEARTBEAT_MS = 15_000;
export const DEFAULT_MAX_SSE_SUBSCRIBERS = 50;

export interface AuditRoutesConfig {
  auditStore: AuditLogStore;
  heartbeatIntervalMs?: number;
  maxSubscribers?: number;
}

function isAuthorizedAdmin(authHeader: string | undefined, expectedToken: string): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return false;
  }
  const provided = authHeader.slice('Bearer '.length);
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expectedToken, 'utf8');
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

export function createAuditRoutes(config: AuditRoutesConfig): Hono {
  const router = new Hono();
  const heartbeatMs = config.heartbeatIntervalMs ?? DEFAULT_AUDIT_HEARTBEAT_MS;
  const maxSubscribers = config.maxSubscribers ?? DEFAULT_MAX_SSE_SUBSCRIBERS;

  router.get('/', (c) => {
    const rawLimit = c.req.query('limit');
    let limit: number | undefined;
    if (rawLimit !== undefined) {
      const parsed = Number.parseInt(rawLimit, 10);
      if (Number.isFinite(parsed) && parsed >= 0) {
        limit = parsed;
      }
    }

    return c.json(
      {
        stats: config.auditStore.getStats(),
        entries: config.auditStore.list(limit),
      },
      200,
    );
  });

  router.post('/clear', (c) => {
    const adminToken = process.env.ADMIN_TOKEN;
    if (adminToken && adminToken.length > 0) {
      if (!isAuthorizedAdmin(c.req.header('authorization'), adminToken)) {
        return c.json({ error: 'Unauthorized' }, 401);
      }
    }

    config.auditStore.clear();
    return c.json(
      {
        status: 'cleared',
        stats: config.auditStore.getStats(),
      },
      200,
    );
  });

  router.get('/stream', (c) => {
    if (config.auditStore.subscriberCount >= maxSubscribers) {
      return c.json(
        { error: 'Too many active audit stream subscribers', maxSubscribers },
        503,
      );
    }

    const encoder = new TextEncoder();
    let cleanupFn: (() => void) | undefined;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let closed = false;

        const safeEnqueue = (frame: string): void => {
          if (closed) {
            return;
          }
          try {
            controller.enqueue(encoder.encode(frame));
          } catch {
            cleanup();
          }
        };

        // 1. Emit initial stats snapshot immediately on connect
        const initialStats = config.auditStore.getStats();
        safeEnqueue(`event: stats\ndata: ${JSON.stringify(initialStats)}\n\n`);

        // 2. Subscribe to real-time audit events
        const unsubscribe = config.auditStore.subscribe((event) => {
          safeEnqueue(`event: audit\ndata: ${JSON.stringify(event)}\n\n`);
        });

        // 3. Periodic keep-alive comment heartbeat (default 15s)
        const timer = setInterval(() => {
          safeEnqueue(': keep-alive\n\n');
        }, heartbeatMs);
        timer.unref?.();

        const onAbort = () => {
          cleanup();
        };

        function cleanup(): void {
          if (closed) {
            return;
          }
          closed = true;
          clearInterval(timer);
          unsubscribe();
          c.req.raw.signal.removeEventListener('abort', onAbort);
          try {
            controller.close();
          } catch {
            // Stream already closed/cancelled
          }
        }

        cleanupFn = cleanup;
        if (c.req.raw.signal.aborted) {
          cleanup();
          return;
        }
        c.req.raw.signal.addEventListener('abort', onAbort, { once: true });
      },
      cancel() {
        cleanupFn?.();
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
      },
    });
  });

  return router;
}
