import { serve } from '@hono/node-server';
import { resolveGroqModel } from '@mcp-guard/core';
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
    if (process.env['GROQ_API_KEY']?.trim()) {
      console.log(`Layer 2 semantic triage: Groq (${resolveGroqModel()})`);
    }
  },
);
