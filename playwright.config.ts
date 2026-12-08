import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { defineConfig, devices } from '@playwright/test';

function resolveEphemeralPort(): number {
  const existing = process.env.MCP_GUARD_E2E_PORT;
  if (existing && Number.isFinite(Number(existing)) && Number(existing) > 0) {
    return Number(existing);
  }

  const allocated = execFileSync(
    process.execPath,
    [
      '-e',
      'const net = require("node:net"); const srv = net.createServer(); srv.listen(0, "127.0.0.1", () => { const addr = srv.address(); process.stdout.write(String(addr.port)); srv.close(); });',
    ],
    { encoding: 'utf8' },
  ).trim();

  process.env.MCP_GUARD_E2E_PORT = allocated;
  return Number(allocated);
}

const e2ePort = resolveEphemeralPort();
const baseURL = `http://127.0.0.1:${e2ePort}`;

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: {
    timeout: 8_000,
  },
  reporter: 'list',
  outputDir: path.join(os.tmpdir(), 'mcp-guard-playwright-results'),
  use: {
    baseURL,
    headless: true,
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: 'node apps/server/dist/index.js',
    url: `${baseURL}/health`,
    reuseExistingServer: false,
    timeout: 20_000,
    env: {
      ...process.env,
      PORT: String(e2ePort),
      GROQ_API_KEY: '',
      CLOUDFLARE_ACCOUNT_ID: '',
      CLOUDFLARE_API_TOKEN: '',
      ADMIN_TOKEN: '',
    },
  },
});
