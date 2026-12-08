import { z } from 'zod';

export const SECURITY_FINDING_CODES = [
  'TOOL_POISONING_MCP03',
  'RUG_PULL_MUTATION',
  'UNICODE_INJECTION',
  'CROSS_SERVER_SHADOWING',
  'PATH_TRAVERSAL_CWE22',
  'COMMAND_INJECTION_MCP05',
  'SECRET_EXFILTRATION',
] as const;

export const SecurityFindingCodeSchema = z.enum(SECURITY_FINDING_CODES);
export type SecurityFindingCode = z.infer<typeof SecurityFindingCodeSchema>;

export const FindingSeveritySchema = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
export type FindingSeverity = z.infer<typeof FindingSeveritySchema>;

export const VerdictSchema = z.enum(['ALLOW', 'WARN', 'BLOCK']);
export type Verdict = z.infer<typeof VerdictSchema>;

export const DetectionLayerSchema = z.enum(['layer1_deterministic', 'layer2_semantic']);
export type DetectionLayer = z.infer<typeof DetectionLayerSchema>;

export const SecurityFindingSchema = z.object({
  code: SecurityFindingCodeSchema,
  severity: FindingSeveritySchema,
  layer: DetectionLayerSchema,
  title: z.string().min(1),
  message: z.string().min(1),
  serverId: z.string().optional(),
  toolName: z.string().optional(),
  fieldPath: z.string().optional(),
  codePoints: z.array(z.string()).optional(),
  revealedText: z.string().optional(),
  evidence: z.record(z.unknown()).optional(),
});
export type SecurityFinding = z.infer<typeof SecurityFindingSchema>;
