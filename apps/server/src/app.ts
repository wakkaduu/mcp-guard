import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serveStatic } from '@hono/node-server/serve-static';
import {
  AuditLogStore,
  McpGuardEngine,
  McpProxyInterceptor,
  SemanticClassifier,
  resolveGroqModel,
  type EngineMode,
  type McpLockfileV1,
  type SemanticClassifierStatus,
} from '@mcp-guard/core';
import { Hono } from 'hono';
import { createAuditRoutes } from './auditRoutes.js';
import { createProxyRoutes } from './proxyRoutes.js';
import type { DnsLookupAllFn } from './ssrfGuard.js';

export const SERVICE_VERSION = '0.1.0';

export interface HealthResponse {
  status: 'ok';
  service: 'mcp-guard';
  version: string;
  uptimeSec: number;
  memoryRssMb: number;
  semanticProviders: SemanticClassifierStatus;
}

export interface CreateAppOptions {
  webDistDir?: string;
  allowLocalhost?: boolean;
  lookupAll?: DnsLookupAllFn;
  lockfile?: McpLockfileV1;
  defaultMode?: EngineMode;
  auditStore?: AuditLogStore;
  engine?: McpGuardEngine;
  interceptor?: McpProxyInterceptor;
  semanticClassifier?: SemanticClassifier;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  auditHeartbeatMs?: number;
}

export function buildHealthPayload(
  semanticStatus?: SemanticClassifierStatus,
): HealthResponse {
  const rssBytes = process.memoryUsage().rss;
  return {
    status: 'ok',
    service: 'mcp-guard',
    version: SERVICE_VERSION,
    uptimeSec: Math.round(process.uptime() * 100) / 100,
    memoryRssMb: Math.round((rssBytes / (1024 * 1024)) * 100) / 100,
    semanticProviders:
      semanticStatus ??
      new SemanticClassifier().getStatus(),
  };
}

function resolveWebDistDir(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, '../../web/dist');
}

export function createApp(optionsOrWebDistDir?: string | CreateAppOptions): Hono {
  const options: CreateAppOptions =
    typeof optionsOrWebDistDir === 'string'
      ? { webDistDir: optionsOrWebDistDir }
      : (optionsOrWebDistDir ?? {});

  const webDistDir = options.webDistDir ?? resolveWebDistDir();
  const defaultMode = options.defaultMode ?? 'enforce';
  const auditStore = options.auditStore ?? new AuditLogStore();
  const semanticClassifier =
    options.semanticClassifier ??
    options.engine?.semanticClassifier ??
    new SemanticClassifier({ groqModel: resolveGroqModel(process.env['GROQ_MODEL']) });
  const engine =
    options.engine ??
    new McpGuardEngine({
      mode: defaultMode,
      semanticClassifier,
      ...(options.lockfile !== undefined ? { lockfile: options.lockfile } : {}),
    });
  const interceptor =
    options.interceptor ??
    new McpProxyInterceptor({
      engine,
      auditStore,
      defaultMode,
    });

  const app = new Hono();

  app.get('/health', (c) => {
    return c.json(buildHealthPayload(semanticClassifier.getStatus()), 200);
  });

  app.route(
    '/api',
    createProxyRoutes({
      engine,
      auditStore,
      interceptor,
      defaultMode,
      ...(options.allowLocalhost !== undefined ? { allowLocalhost: options.allowLocalhost } : {}),
      ...(options.lookupAll !== undefined ? { lookupAll: options.lookupAll } : {}),
      ...(options.lockfile !== undefined ? { lockfile: options.lockfile } : {}),
      ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
      ...(options.upstreamTimeoutMs !== undefined
        ? { upstreamTimeoutMs: options.upstreamTimeoutMs }
        : {}),
    }),
  );

  app.route(
    '/api/audit',
    createAuditRoutes({
      auditStore,
      ...(options.auditHeartbeatMs !== undefined
        ? { heartbeatIntervalMs: options.auditHeartbeatMs }
        : {}),
    }),
  );

  app.all('/api/*', (c) => {
    return c.json({ error: 'Not Found', path: c.req.path }, 404);
  });

  if (existsSync(webDistDir)) {
    const relativeRoot = path.relative(process.cwd(), webDistDir) || '.';
    app.use('/*', serveStatic({ root: relativeRoot }));

    const indexPath = path.join(webDistDir, 'index.html');
    app.get('*', (c) => {
      if (c.req.path === '/health' || c.req.path.startsWith('/api/')) {
        return c.json({ error: 'Not Found' }, 404);
      }
      if (existsSync(indexPath)) {
        const html = readFileSync(indexPath, 'utf8');
        return c.html(html, 200);
      }
      return c.text('Not Found', 404);
    });
  }

  return app;
}

export * from './auditRoutes.js';
export * from './bodyLimit.js';
export * from './proxyRoutes.js';
export * from './sseParser.js';
export * from './ssrfGuard.js';
