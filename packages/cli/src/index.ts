#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  McpGuardEngine,
  McpLockfileV1Schema,
  McpToolSchema,
  ToolsCallRequestSchema,
  calculateRiskScore,
  createLockfile,
  determineVerdict,
  scanCrossServerShadowing,
  verifyAgainstLockfile,
  type EngineMode,
  type InspectionResult,
  type McpLockfileV1,
  type McpTool,
  type SecurityFinding,
  type ToolCallInput,
} from '@mcp-guard/core';
import { z } from 'zod';

export const CLI_VERSION = '0.1.0';

const HELP_TEXT = `mcp-guard v${CLI_VERSION} — Zero-trust deterministic security engine & lockfile CLI for MCP

Usage:
  mcp-guard lock <file> --server <id> [--out <lockfile>] [--json]
  mcp-guard verify <file> --lock <lockfile> --server <id> [--mode enforce|audit] [--json]
  mcp-guard scan <file> [--server <id>] [--lock <lockfile>] [--mode enforce|audit] [--json]
  mcp-guard wrap [options]

Commands:
  lock      Generate or update mcp-lock.json v1 from a tools/list payload or tool array
  verify    Verify live server tools against mcp-lock.json
  scan      Run full Layer 1 inspection on tools/list or tools/call JSON (honors --lock for both)
  wrap      Wrap an MCP stdio/HTTP server with the live proxy (Gate 2)

Options:
  -s, --server <id>       MCP server identifier
  -o, --out <path>        Output lockfile path for 'lock' (default: mcp-lock.json)
  -l, --lock <path>       Input lockfile path for 'verify' or 'scan' (flags unpinned tools/call too)
  -m, --mode <mode>       'enforce' (default: exits 2 on BLOCK/mutation, 0 on ALLOW/WARN)
                          or 'audit' (downgrades blocks to WARN and exits 0)
      --json              Emit structured JSON output
  -h, --help              Show this help message
  -v, --version           Show version number
`;

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

type ParsedPayload =
  | { kind: 'tools_list'; tools: McpTool[] }
  | { kind: 'tool_call'; toolCall: ToolCallInput }
  | { kind: 'multi_server'; servers: Record<string, McpTool[]> };

const ToolsArraySchema = z.array(McpToolSchema);
const MultiServerRegistrySchema = z.object({
  servers: z.record(z.string(), z.array(McpToolSchema)),
});
const BareToolCallParamsSchema = z.object({
  name: z.string().min(1),
  arguments: z.record(z.unknown()).optional(),
});

/**
 * Validates MCP JSON payloads with Zod while returning the raw parsed JSON objects
 * so own `__proto__` keys from `JSON.parse()` are preserved rather than stripped during cloning.
 */
function parseInputPayload(rawValue: unknown): ParsedPayload {
  // 1. Plain McpTool[]
  if (Array.isArray(rawValue) && ToolsArraySchema.safeParse(rawValue).success) {
    return { kind: 'tools_list', tools: rawValue as McpTool[] };
  }

  if (typeof rawValue !== 'object' || rawValue === null) {
    throw new Error('Expected JSON array of tools or MCP JSON-RPC object');
  }

  const obj = rawValue as Record<string, unknown>;

  // 2. JSON-RPC 2.0 tools/call request envelope
  if (obj['method'] === 'tools/call') {
    if (ToolsCallRequestSchema.safeParse(obj).success) {
      return { kind: 'tool_call', toolCall: obj as unknown as ToolCallInput };
    }
    if (BareToolCallParamsSchema.safeParse(obj['params']).success) {
      return { kind: 'tool_call', toolCall: obj['params'] as ToolCallInput };
    }
  }

  // 3. JSON-RPC 2.0 tools/list response envelope: { jsonrpc: "2.0", id, result: { tools: [...] } }
  if (typeof obj['result'] === 'object' && obj['result'] !== null) {
    const resultObj = obj['result'] as Record<string, unknown>;
    if (Array.isArray(resultObj['tools']) && ToolsArraySchema.safeParse(resultObj['tools']).success) {
      return { kind: 'tools_list', tools: resultObj['tools'] as McpTool[] };
    }
  }

  // 4. ToolsListResult object: { tools: [...] }
  if ('tools' in obj && Array.isArray(obj['tools']) && ToolsArraySchema.safeParse(obj['tools']).success) {
    return { kind: 'tools_list', tools: obj['tools'] as McpTool[] };
  }

  // 5. Multi-server registry object: { servers: { serverA: [...], serverB: [...] } }
  if ('servers' in obj && !('lockfileVersion' in obj)) {
    if (MultiServerRegistrySchema.safeParse(obj).success) {
      return { kind: 'multi_server', servers: obj['servers'] as Record<string, McpTool[]> };
    }
  }

  // 6. Single McpTool object (has inputSchema)
  if ('inputSchema' in obj && McpToolSchema.safeParse(obj).success) {
    return { kind: 'tools_list', tools: [obj as McpTool] };
  }

  // 7. Bare tools/call params object: { name: "...", arguments: { ... } }
  if ('name' in obj && !('inputSchema' in obj) && BareToolCallParamsSchema.safeParse(obj).success) {
    return { kind: 'tool_call', toolCall: obj as unknown as ToolCallInput };
  }

  throw new Error(
    'Unrecognized MCP JSON payload: expected tools array, tools/list response, or tools/call request',
  );
}

function readJsonFile(filePath: string): unknown {
  const resolved = path.resolve(filePath);
  if (!existsSync(resolved)) {
    throw new Error(`File not found: ${filePath}`);
  }
  const raw = readFileSync(resolved, 'utf8');
  return JSON.parse(raw) as unknown;
}

function loadLockfile(filePath: string): McpLockfileV1 {
  const raw = readJsonFile(filePath);
  const parsed = McpLockfileV1Schema.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`Invalid mcp-lock.json (${filePath}): ${parsed.error.message}`);
  }
  return parsed.data;
}

function parseMode(rawMode: unknown): EngineMode {
  if (rawMode === undefined || rawMode === 'enforce') {
    return 'enforce';
  }
  if (rawMode === 'audit') {
    return 'audit';
  }
  throw new Error(`Invalid --mode "${String(rawMode)}" (expected "enforce" or "audit")`);
}

function formatFindingsReport(result: InspectionResult): string {
  const lines: string[] = [];
  lines.push(
    `MCP-Guard Verdict: ${result.verdict} | Server: ${result.serverId} | Risk Score: ${result.riskScore}/100 | Mode: ${result.mode} | ${result.durationMs.toFixed(2)}ms`,
  );

  if (result.lockfileDiff) {
    const d = result.lockfileDiff;
    lines.push(
      `Lockfile Diff: unchanged=${d.unchangedTools.length}, mutated=${d.mutatedTools.length}, added=${d.addedTools.length}, removed=${d.removedTools.length} (manifestMatch=${String(d.manifestMatch)})`,
    );
  }

  if (result.findings.length === 0) {
    lines.push('Findings: 0 (clean)');
  } else {
    lines.push(`Findings (${result.findings.length}):`);
    for (const f of result.findings) {
      const loc = [f.toolName ? `tool=${f.toolName}` : '', f.fieldPath ? `path=${f.fieldPath}` : '']
        .filter(Boolean)
        .join(' ');
      lines.push(`  - [${f.severity}] ${f.code}${loc ? ` (${loc})` : ''}: ${f.message}`);
      if (f.codePoints && f.codePoints.length > 0) {
        lines.push(`      codePoints: ${f.codePoints.join(', ')}`);
      }
      if (f.revealedText) {
        lines.push(`      revealedText: ${f.revealedText}`);
      }
    }
  }

  return `${lines.join('\n')}\n`;
}

export function runCli(argv: string[], io: CliIo = DEFAULT_IO): number {
  let parsedArgs: ReturnType<typeof parseArgs>;
  try {
    parsedArgs = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
        server: { type: 'string', short: 's' },
        out: { type: 'string', short: 'o' },
        lock: { type: 'string', short: 'l' },
        mode: { type: 'string', short: 'm' },
        json: { type: 'boolean' },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`Argument error: ${msg}\n\n${HELP_TEXT}`);
    return 1;
  }

  const { values, positionals } = parsedArgs;

  if (values.version) {
    io.stdout(`mcp-guard v${CLI_VERSION}\n`);
    return 0;
  }

  if (values.help || positionals.length === 0) {
    io.stdout(HELP_TEXT);
    return 0;
  }

  const command = positionals[0];

  try {
    switch (command) {
      case 'lock': {
        const inputFile = positionals[1];
        const serverId = typeof values.server === 'string' ? values.server.trim() : '';
        const outFile =
          typeof values.out === 'string' && values.out.trim().length > 0
            ? values.out.trim()
            : 'mcp-lock.json';

        if (!inputFile) {
          io.stderr('Missing <file> argument for "mcp-guard lock".\n');
          return 1;
        }
        if (!serverId) {
          io.stderr('Missing required --server <id> option for "mcp-guard lock".\n');
          return 1;
        }

        const payload = parseInputPayload(readJsonFile(inputFile));
        if (payload.kind !== 'tools_list') {
          io.stderr('Expected a tools/list payload or tool array for "mcp-guard lock".\n');
          return 1;
        }

        const resolvedOut = path.resolve(outFile);
        let existingLockfile: McpLockfileV1 | undefined;
        if (existsSync(resolvedOut)) {
          existingLockfile = loadLockfile(resolvedOut);
        }

        const lockfile = createLockfile(serverId, payload.tools, {
          ...(existingLockfile !== undefined ? { existingLockfile } : {}),
        });

        mkdirSync(path.dirname(resolvedOut), { recursive: true });
        writeFileSync(resolvedOut, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');

        const serverEntry = lockfile.servers[serverId]!;
        if (values.json) {
          io.stdout(
            `${JSON.stringify(
              {
                status: 'locked',
                serverId,
                outFile: resolvedOut,
                toolCount: payload.tools.length,
                manifestSha256: serverEntry.manifestSha256,
              },
              null,
              2,
            )}\n`,
          );
        } else {
          io.stdout(
            `Locked ${payload.tools.length} tool(s) for server "${serverId}" -> ${outFile} (manifest SHA-256: ${serverEntry.manifestSha256})\n`,
          );
        }
        return 0;
      }

      case 'verify': {
        const inputFile = positionals[1];
        const serverId = typeof values.server === 'string' ? values.server.trim() : '';
        const lockFile =
          typeof values.lock === 'string' && values.lock.trim().length > 0
            ? values.lock.trim()
            : 'mcp-lock.json';
        const mode = parseMode(values.mode);

        if (!inputFile) {
          io.stderr('Missing <file> argument for "mcp-guard verify".\n');
          return 1;
        }
        if (!serverId) {
          io.stderr('Missing required --server <id> option for "mcp-guard verify".\n');
          return 1;
        }

        const start = performance.now();
        const payload = parseInputPayload(readJsonFile(inputFile));
        if (payload.kind !== 'tools_list') {
          io.stderr('Expected a tools/list payload or tool array for "mcp-guard verify".\n');
          return 1;
        }

        const lockfile = loadLockfile(lockFile);
        const verification = verifyAgainstLockfile(lockfile, serverId, payload.tools, {
          mode: mode === 'audit' ? 'audit' : 'strict',
        });

        const verdict = determineVerdict(verification.findings, mode);
        const riskScore = calculateRiskScore(verification.findings);
        const durationMs = Math.round((performance.now() - start) * 1000) / 1000;

        const result: InspectionResult = {
          verdict,
          mode,
          serverId,
          riskScore,
          findings: verification.findings,
          durationMs,
          lockfileDiff: verification.diff,
        };

        if (values.json) {
          io.stdout(`${JSON.stringify(result, null, 2)}\n`);
        } else {
          io.stdout(formatFindingsReport(result));
        }

        return verdict === 'BLOCK' ? 2 : 0;
      }

      case 'scan': {
        const inputFile = positionals[1];
        if (!inputFile) {
          io.stderr('Missing <file> argument for "mcp-guard scan".\n');
          return 1;
        }

        const serverId =
          typeof values.server === 'string' && values.server.trim().length > 0
            ? values.server.trim()
            : 'default';
        const mode = parseMode(values.mode);
        const lockfile =
          typeof values.lock === 'string' && values.lock.trim().length > 0
            ? loadLockfile(values.lock.trim())
            : undefined;

        const engine = new McpGuardEngine({
          mode,
          ...(lockfile !== undefined ? { lockfile } : {}),
        });

        const payload = parseInputPayload(readJsonFile(inputFile));
        let result: InspectionResult;

        if (payload.kind === 'tools_list') {
          result = engine.inspectToolsList(serverId, payload.tools);
        } else if (payload.kind === 'tool_call') {
          result = engine.inspectToolCall(serverId, payload.toolCall);
        } else {
          const start = performance.now();
          const allFindings: SecurityFinding[] = [];
          for (const srvId of Object.keys(payload.servers)) {
            const srvTools = payload.servers[srvId];
            if (srvTools !== undefined) {
              const singleResult = engine.inspectToolsList(srvId, srvTools, { mode });
              allFindings.push(...singleResult.findings);
            }
          }
          allFindings.push(...scanCrossServerShadowing(payload.servers));
          const durationMs = Math.round((performance.now() - start) * 1000) / 1000;
          result = {
            verdict: determineVerdict(allFindings, mode),
            mode,
            serverId: 'multi-server',
            riskScore: calculateRiskScore(allFindings),
            findings: allFindings,
            durationMs,
          };
        }

        if (values.json) {
          io.stdout(`${JSON.stringify(result, null, 2)}\n`);
        } else {
          io.stdout(formatFindingsReport(result));
        }

        return result.verdict === 'BLOCK' ? 2 : 0;
      }

      case 'wrap': {
        io.stdout('Command "wrap" proxy transport is scheduled for Gate 2.\n');
        return 0;
      }

      default: {
        io.stderr(`Unknown command: ${command}\n\n${HELP_TEXT}`);
        return 1;
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (values.json) {
      io.stderr(`${JSON.stringify({ error: message })}\n`);
    } else {
      io.stderr(`Error: ${message}\n`);
    }
    return 1;
  }
}

function isExecutedDirectly(): boolean {
  const entryArg = process.argv[1];
  if (!entryArg) {
    return false;
  }
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const invokedPath = realpathSync(path.resolve(entryArg));
    return selfPath === invokedPath;
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  process.exitCode = runCli(process.argv.slice(2));
}
