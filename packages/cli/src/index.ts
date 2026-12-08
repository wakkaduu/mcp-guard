#!/usr/bin/env node
import { parseArgs } from 'node:util';

const VERSION = '0.1.0';

const HELP_TEXT = `mcp-guard v${VERSION} — Zero-trust security proxy & lockfile CLI for MCP

Usage:
  mcp-guard <command> [options]

Commands:
  wrap      Wrap an MCP stdio server with the zero-trust proxy (Gate 1)
  lock      Generate or update mcp-lock.json from a server's tools/list (Gate 1)
  verify    Verify live server tools against mcp-lock.json (Gate 2)

Options:
  -h, --help     Show this help message
  -v, --version  Show version number
`;

function main(): void {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    strict: false,
    options: {
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
    },
  });

  if (values.version) {
    process.stdout.write(`mcp-guard v${VERSION}\n`);
    return;
  }

  if (values.help || positionals.length === 0) {
    process.stdout.write(HELP_TEXT);
    return;
  }

  const command = positionals[0];
  switch (command) {
    case 'wrap':
    case 'lock':
    case 'verify':
      process.stdout.write(
        `Command "${command}" is scheduled for Gates 1-2. Run with --help for usage.\n`,
      );
      return;
    default:
      process.stderr.write(`Unknown command: ${command}\n\n${HELP_TEXT}`);
      process.exitCode = 1;
  }
}

main();
