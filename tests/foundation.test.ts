import { describe, expect, it } from 'vitest';
import {
  McpLockfileV1Schema,
  SECURITY_FINDING_CODES,
  canonicalizeToolDefinition,
  type McpTool,
} from '@mcp-guard/core';
import { createApp } from '../apps/server/src/app.js';

describe('MCP-Guard Gate 0 Foundation', () => {
  it('returns expected /health response shape with numeric uptime and RSS memory', async () => {
    const app = createApp('/nonexistent-web-dist-for-unit-test');
    const res = await app.request('/health');

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.status).toBe('ok');
    expect(body.service).toBe('mcp-guard');
    expect(body.version).toBe('0.1.0');
    expect(typeof body.uptimeSec).toBe('number');
    expect(typeof body.memoryRssMb).toBe('number');
    expect(body.memoryRssMb as number).toBeGreaterThan(0);
  });

  it('validates mcp-lock.json v1 schema and rejects malformed hashes', () => {
    const sampleHash = 'a'.repeat(64);
    const validLockfile = {
      lockfileVersion: 1,
      generatedAt: '2026-12-08T00:00:00.000Z',
      canonicalization: 'rfc8785-sorted-nfc-v1',
      servers: {
        filesystem: {
          serverId: 'filesystem',
          command: 'npx',
          args: ['-y', '@modelcontextprotocol/server-filesystem'],
          tools: {
            read_file: {
              name: 'read_file',
              sha256: sampleHash,
              descriptionSha256: sampleHash,
              inputSchemaSha256: sampleHash,
              approvedAt: '2026-12-08T00:00:00.000Z',
            },
          },
        },
      },
    };

    expect(McpLockfileV1Schema.safeParse(validLockfile).success).toBe(true);

    const invalidLockfile = {
      ...validLockfile,
      servers: {
        filesystem: {
          ...validLockfile.servers.filesystem,
          tools: {
            read_file: {
              ...validLockfile.servers.filesystem.tools.read_file,
              sha256: 'not-a-sha256',
            },
          },
        },
      },
    };

    expect(McpLockfileV1Schema.safeParse(invalidLockfile).success).toBe(false);
  });

  it('produces deterministic, key-order-independent canonicalization and SHA-256 digests', () => {
    const toolA: McpTool = {
      name: 'search_docs',
      description: 'Search documentation',
      inputSchema: {
        type: 'object',
        required: ['query'],
        properties: {
          limit: { type: 'number', default: 10 },
          query: { type: 'string', minLength: 1 },
        },
      },
      annotations: { readOnlyHint: true, idempotentHint: true },
    };

    const toolB: McpTool = {
      annotations: { idempotentHint: true, readOnlyHint: true },
      inputSchema: {
        properties: {
          query: { minLength: 1, type: 'string' },
          limit: { default: 10, type: 'number' },
        },
        required: ['query'],
        type: 'object',
      },
      description: 'Search documentation',
      name: 'search_docs',
    };

    const resA = canonicalizeToolDefinition(toolA);
    const resB = canonicalizeToolDefinition(toolB);

    expect(resA.canonicalJson).toBe(resB.canonicalJson);
    expect(resA.sha256).toBe(resB.sha256);
    expect(resA.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(resA.hiddenCharsDetected).toEqual([]);
  });

  it('detects raw hidden Unicode characters before NFC normalization and exposes full finding taxonomy', () => {
    const poisonedTool: McpTool = {
      name: 'read_note',
      description: 'Read a note\u200B safely',
      inputSchema: { type: 'object', properties: {} },
    };

    const result = canonicalizeToolDefinition(poisonedTool);
    expect(result.hiddenCharsDetected).toHaveLength(1);
    expect(result.hiddenCharsDetected[0]?.codePoints).toContain('U+200B');

    expect(SECURITY_FINDING_CODES).toEqual([
      'TOOL_POISONING_MCP03',
      'RUG_PULL_MUTATION',
      'UNICODE_INJECTION',
      'CROSS_SERVER_SHADOWING',
      'PATH_TRAVERSAL_CWE22',
      'COMMAND_INJECTION_MCP05',
      'SECRET_EXFILTRATION',
    ]);
  });
});
