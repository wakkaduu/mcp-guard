import { spawn } from 'node:child_process';
import { appendFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import type { Readable, Writable } from 'node:stream';
import {
  AuditLogStore,
  JSONRPC_ERR_INVALID_REQUEST,
  McpGuardEngine,
  McpProxyInterceptor,
  type EngineMode,
  type McpLockfileV1,
} from '@mcp-guard/core';

export const DEFAULT_MAX_STDIO_LINE_BYTES = 2 * 1024 * 1024; // 2 MB
const SIGKILL_ESCALATION_MS = 2_000;
const OVERSIZED_PREVIEW_CHARS = 512;

export interface NdjsonLineReaderOptions {
  maxLineBytes?: number;
  onLine: (line: string) => void;
  onOversizedLine?: (byteCount: number, preview: string) => void;
}

function extractJsonRpcIdFromPreview(preview: string): string | number | null | undefined {
  const match = /"id"\s*:\s*("(?:\\.|[^"\\]){0,256}"|-?\d+(?:\.\d+)?|null)/.exec(preview);
  if (!match || !match[1]) {
    return undefined;
  }
  try {
    return JSON.parse(match[1]) as string | number | null;
  } catch {
    return undefined;
  }
}

/**
 * Chunk-safe UTF-8 NDJSON line framer using `StringDecoder` with a hard per-line
 * byte cap (`2 MB` default) to prevent OOM DoS on newline-less streams.
 */
export class NdjsonLineReader {
  private readonly maxLineBytes: number;
  private readonly onLine: (line: string) => void;
  private readonly onOversizedLine: ((byteCount: number, preview: string) => void) | undefined;
  private readonly decoder = new StringDecoder('utf8');
  private buffer = '';
  private bufferBytes = 0;
  private discardingOversized = false;
  private discardedBytes = 0;

  constructor(options: NdjsonLineReaderOptions) {
    this.maxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_STDIO_LINE_BYTES;
    this.onLine = options.onLine;
    this.onOversizedLine = options.onOversizedLine;
  }

  public push(chunk: Buffer | string): void {
    const decoded = typeof chunk === 'string' ? chunk : this.decoder.write(chunk);
    if (decoded.length === 0) {
      return;
    }
    this.processText(decoded);
  }

  public end(): void {
    const tail = this.decoder.end();
    if (tail.length > 0) {
      this.processText(tail);
    }

    if (this.discardingOversized) {
      this.discardingOversized = false;
      this.discardedBytes = 0;
      this.buffer = '';
      this.bufferBytes = 0;
      return;
    }

    if (this.buffer.length > 0) {
      const line = this.buffer.endsWith('\r') ? this.buffer.slice(0, -1) : this.buffer;
      this.buffer = '';
      this.bufferBytes = 0;
      if (line.trim().length > 0) {
        this.onLine(line);
      }
    }
  }

  private processText(text: string): void {
    let startIdx = 0;

    while (startIdx < text.length) {
      const newlineIdx = text.indexOf('\n', startIdx);

      if (this.discardingOversized) {
        if (newlineIdx === -1) {
          this.discardedBytes += Buffer.byteLength(text.slice(startIdx), 'utf8');
          return;
        }
        this.discardedBytes += Buffer.byteLength(text.slice(startIdx, newlineIdx), 'utf8');
        this.discardingOversized = false;
        this.discardedBytes = 0;
        startIdx = newlineIdx + 1;
        continue;
      }

      if (newlineIdx === -1) {
        const remaining = text.slice(startIdx);
        const addedBytes = Buffer.byteLength(remaining, 'utf8');
        if (this.bufferBytes + addedBytes > this.maxLineBytes) {
          const totalOversize = this.bufferBytes + addedBytes;
          const preview = (this.buffer + remaining).slice(0, OVERSIZED_PREVIEW_CHARS);
          this.buffer = '';
          this.bufferBytes = 0;
          this.discardingOversized = true;
          this.discardedBytes = totalOversize;
          this.onOversizedLine?.(totalOversize, preview);
          return;
        }
        this.buffer += remaining;
        this.bufferBytes += addedBytes;
        return;
      }

      const segment = text.slice(startIdx, newlineIdx);
      const segmentBytes = Buffer.byteLength(segment, 'utf8');
      startIdx = newlineIdx + 1;

      if (this.bufferBytes + segmentBytes > this.maxLineBytes) {
        const totalOversize = this.bufferBytes + segmentBytes;
        const preview = (this.buffer + segment).slice(0, OVERSIZED_PREVIEW_CHARS);
        this.buffer = '';
        this.bufferBytes = 0;
        this.onOversizedLine?.(totalOversize, preview);
        continue;
      }

      const rawLine = this.buffer.length > 0 ? this.buffer + segment : segment;
      this.buffer = '';
      this.bufferBytes = 0;

      const cleanLine = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
      if (cleanLine.trim().length > 0) {
        this.onLine(cleanLine);
      }
    }
  }
}

export interface StdioProxyOptions {
  command: string;
  args: string[];
  serverId: string;
  mode: EngineMode;
  lockfile?: McpLockfileV1;
  auditFilePath?: string;
  maxLineBytes?: number;
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
  env?: NodeJS.ProcessEnv;
}

/**
 * Spawns an upstream MCP stdio server behind `McpProxyInterceptor`.
 *
 * Protocol invariant: `stdout` ONLY ever receives newline-delimited JSON-RPC 2.0 frames.
 * All diagnostics and alerts are written exclusively to `stderr`.
 */
export async function runStdioProxy(options: StdioProxyOptions): Promise<number> {
  const clientStdin = options.stdin ?? process.stdin;
  const clientStdout = options.stdout ?? process.stdout;
  const clientStderr = options.stderr ?? process.stderr;
  const maxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_STDIO_LINE_BYTES;

  const auditStore = new AuditLogStore();
  const engine = new McpGuardEngine({
    mode: options.mode,
    ...(options.lockfile !== undefined ? { lockfile: options.lockfile } : {}),
  });
  const interceptor = new McpProxyInterceptor({
    engine,
    auditStore,
    defaultMode: options.mode,
  });

  let unsubscribeAudit: (() => void) | undefined;
  if (options.auditFilePath) {
    const resolvedAudit = path.resolve(options.auditFilePath);
    mkdirSync(path.dirname(resolvedAudit), { recursive: true });
    unsubscribeAudit = auditStore.subscribe((event) => {
      try {
        appendFileSync(resolvedAudit, `${JSON.stringify(event)}\n`, 'utf8');
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        clientStderr.write(`[mcp-guard] Failed writing audit log: ${msg}\n`);
      }
    });
  }

  return await new Promise<number>((resolve) => {
    let settled = false;
    let sigkillTimer: ReturnType<typeof setTimeout> | undefined;

    const finish = (code: number) => {
      if (settled) {
        return;
      }
      settled = true;
      if (sigkillTimer !== undefined) {
        clearTimeout(sigkillTimer);
        sigkillTimer = undefined;
      }
      cleanupListeners();
      unsubscribeAudit?.();
      resolve(code);
    };

    const child = spawn(options.command, options.args, {
      stdio: ['pipe', 'pipe', 'inherit'],
      ...(options.env !== undefined ? { env: options.env } : {}),
    });

    const writeJsonRpcToClient = (payload: unknown): void => {
      const ok = clientStdout.write(`${JSON.stringify(payload)}\n`);
      if (!ok && child.stdout && !child.stdout.destroyed) {
        child.stdout.pause();
        clientStdout.once('drain', () => {
          if (child.stdout && !child.stdout.destroyed) {
            child.stdout.resume();
          }
        });
      }
    };

    const writeJsonRpcToUpstream = (payload: unknown): void => {
      if (child.stdin && !child.stdin.destroyed && child.stdin.writable) {
        const ok = child.stdin.write(`${JSON.stringify(payload)}\n`);
        if (!ok) {
          clientStdin.pause();
          child.stdin.once('drain', () => {
            clientStdin.resume();
          });
        }
      }
    };

    const clientReader = new NdjsonLineReader({
      maxLineBytes,
      onLine: (line) => {
        const decision = interceptor.interceptClientMessage(line, {
          serverId: options.serverId,
          transport: 'stdio',
          mode: options.mode,
          ...(options.lockfile !== undefined ? { lockfile: options.lockfile } : {}),
        });

        if (decision.action === 'block') {
          clientStderr.write(
            `[mcp-guard] BLOCKED client->server message for "${options.serverId}" (risk=${decision.riskScore})\n`,
          );
          if (decision.syntheticErrorResponse !== undefined) {
            writeJsonRpcToClient(decision.syntheticErrorResponse);
          }
          return;
        }

        if (
          decision.immediateErrorResponses &&
          decision.immediateErrorResponses.length > 0
        ) {
          for (const errResp of decision.immediateErrorResponses) {
            writeJsonRpcToClient(errResp);
          }
        }

        if (decision.forwardMessage !== undefined) {
          writeJsonRpcToUpstream(decision.forwardMessage);
        }
      },
      onOversizedLine: (bytes) => {
        clientStderr.write(
          `[mcp-guard] Rejected oversized client JSON-RPC frame (${bytes} bytes > ${maxLineBytes} limit)\n`,
        );
        writeJsonRpcToClient({
          jsonrpc: '2.0',
          id: null,
          error: {
            code: JSONRPC_ERR_INVALID_REQUEST,
            message: `MCP-Guard rejected oversized JSON-RPC frame exceeding ${maxLineBytes} bytes`,
          },
        });
      },
    });

    const serverReader = new NdjsonLineReader({
      maxLineBytes,
      onLine: (line) => {
        const decision = interceptor.interceptServerMessage(line, {
          serverId: options.serverId,
          transport: 'stdio',
          mode: options.mode,
          ...(options.lockfile !== undefined ? { lockfile: options.lockfile } : {}),
        });

        if (decision.action === 'replace') {
          clientStderr.write(
            `[mcp-guard] BLOCKED server->client payload from "${options.serverId}" (risk=${decision.riskScore})\n`,
          );
        }

        if (decision.action !== 'drop' && decision.outputMessage !== undefined) {
          writeJsonRpcToClient(decision.outputMessage);
        }
      },
      onOversizedLine: (bytes, preview) => {
        clientStderr.write(
          `[mcp-guard] Dropped oversized upstream JSON-RPC frame from "${options.serverId}" (${bytes} bytes > ${maxLineBytes} limit)\n`,
        );
        const extractedId = extractJsonRpcIdFromPreview(preview);
        if (extractedId !== undefined) {
          writeJsonRpcToClient({
            jsonrpc: '2.0',
            id: extractedId,
            error: {
              code: JSONRPC_ERR_INVALID_REQUEST,
              message: `MCP-Guard rejected oversized upstream JSON-RPC frame exceeding ${maxLineBytes} bytes`,
            },
          });
        }
      },
    });

    const scheduleSigkillEscalation = () => {
      if (sigkillTimer !== undefined || child.exitCode !== null) {
        return;
      }
      sigkillTimer = setTimeout(() => {
        if (child.exitCode === null && !child.killed) {
          try {
            child.kill('SIGKILL');
          } catch {
            // Child already exited
          }
        }
      }, SIGKILL_ESCALATION_MS);
      sigkillTimer.unref?.();
    };

    const onClientData = (chunk: Buffer | string) => {
      clientReader.push(chunk);
    };

    const onClientEnd = () => {
      clientReader.end();
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.end();
      }
    };

    const onSigInt = () => {
      if (child.exitCode === null) {
        child.kill('SIGINT');
        scheduleSigkillEscalation();
      }
    };

    const onSigTerm = () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        scheduleSigkillEscalation();
      }
    };

    function cleanupListeners(): void {
      clientStdin.off('data', onClientData);
      clientStdin.off('end', onClientEnd);
      clientStdin.off('close', onClientEnd);
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    }

    clientStdin.on('data', onClientData);
    clientStdin.once('end', onClientEnd);
    clientStdin.once('close', onClientEnd);

    if (clientStdin === process.stdin) {
      clientStdin.resume();
    }

    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    child.stdout?.on('data', (chunk: Buffer) => {
      serverReader.push(chunk);
    });

    child.stdout?.once('end', () => {
      serverReader.end();
    });

    child.once('error', (err) => {
      clientStderr.write(`[mcp-guard] Failed to spawn "${options.command}": ${err.message}\n`);
      finish(1);
    });

    child.once('close', (code, signal) => {
      serverReader.end();
      if (code !== null) {
        finish(code);
      } else if (signal) {
        finish(1);
      } else {
        finish(0);
      }
    });
  });
}
