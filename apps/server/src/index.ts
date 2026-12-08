import { serve } from '@hono/node-server';
import { createApp } from './app.js';

const port = Number(process.env.PORT) || 8080;
const hostname = '0.0.0.0';
const app = createApp();

serve(
  {
    fetch: app.fetch,
    port,
    hostname,
  },
  (info) => {
    console.log(`mcp-guard server listening on http://${hostname}:${info.port}`);
  },
);
