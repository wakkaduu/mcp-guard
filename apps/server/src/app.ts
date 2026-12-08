import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';

export const SERVICE_VERSION = '0.1.0';

export interface HealthResponse {
  status: 'ok';
  service: 'mcp-guard';
  version: string;
  uptimeSec: number;
  memoryRssMb: number;
}

export function buildHealthPayload(): HealthResponse {
  const rssBytes = process.memoryUsage().rss;
  return {
    status: 'ok',
    service: 'mcp-guard',
    version: SERVICE_VERSION,
    uptimeSec: Math.round(process.uptime() * 100) / 100,
    memoryRssMb: Math.round((rssBytes / (1024 * 1024)) * 100) / 100,
  };
}

function resolveWebDistDir(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, '../../web/dist');
}

export function createApp(webDistDir = resolveWebDistDir()): Hono {
  const app = new Hono();

  app.get('/health', (c) => {
    return c.json(buildHealthPayload(), 200);
  });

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
