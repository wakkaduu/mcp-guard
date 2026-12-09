import type { SecurityFindingCode } from './api';

/** Recommended next step per finding code. Static guidance, written for operators. */
export const REMEDIATION: Record<SecurityFindingCode, string> = {
  TOOL_POISONING_MCP03:
    'Do not approve this manifest. Remove the instruction from the tool metadata, review the server, then re-pin with mcp-guard lock.',
  RUG_PULL_MUTATION:
    'Treat the server as untrusted until the change is reviewed. Compare the tool with its pinned version and re-pin only if the change was intended.',
  UNICODE_INJECTION:
    'Reject metadata that contains invisible code points. Strip Tag, BiDi and zero-width characters at the source before re-pinning.',
  CROSS_SERVER_SHADOWING:
    'Rename or remove the colliding tool, and scope trusted tool names to their server in the host configuration.',
  PATH_TRAVERSAL_CWE22:
    'Reject the call. Normalize paths on the server and enforce an allow-listed root directory.',
  COMMAND_INJECTION_MCP05:
    'Reject the call. Pass arguments as an argv array instead of a shell string, and allow-list executables.',
  SECRET_EXFILTRATION:
    'Rotate the exposed credentials. Keep secrets in the host, out of tool arguments and model context.',
};
