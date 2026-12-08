import { z } from 'zod';

export const Sha256HexSchema = z
  .string()
  .regex(/^[a-f0-9]{64}$/, 'Expected lowercase 64-character SHA-256 hex digest');

export const LockedToolEntrySchema = z.object({
  name: z.string().min(1),
  sha256: Sha256HexSchema,
  descriptionSha256: Sha256HexSchema,
  inputSchemaSha256: Sha256HexSchema,
  titleSha256: Sha256HexSchema.optional(),
  outputSchemaSha256: Sha256HexSchema.optional(),
  annotationsSha256: Sha256HexSchema.optional(),
  metaSha256: Sha256HexSchema.optional(),
  extensionsSha256: Sha256HexSchema.optional(),
  hasHiddenUnicode: z.boolean().optional(),
  approvedAt: z.string().datetime(),
});
export type LockedToolEntry = z.infer<typeof LockedToolEntrySchema>;

export const LockedServerEntrySchema = z.object({
  serverId: z.string().min(1),
  manifestSha256: Sha256HexSchema.optional(),
  command: z.string().optional(),
  args: z.array(z.string()).optional(),
  url: z.string().url().optional(),
  tools: z.record(z.string(), LockedToolEntrySchema),
});
export type LockedServerEntry = z.infer<typeof LockedServerEntrySchema>;

export const McpLockfileV1Schema = z.object({
  lockfileVersion: z.literal(1),
  generatedAt: z.string().datetime(),
  canonicalization: z.literal('rfc8785-sorted-nfc-v1'),
  servers: z.record(z.string(), LockedServerEntrySchema),
});
export type McpLockfileV1 = z.infer<typeof McpLockfileV1Schema>;
