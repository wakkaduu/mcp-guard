import { z } from 'zod';

export const JsonRpcIdSchema = z.union([z.string(), z.number().int(), z.null()]);
export type JsonRpcId = z.infer<typeof JsonRpcIdSchema>;

export const McpToolSchema = z
  .object({
    name: z.string().min(1),
    title: z.string().optional(),
    description: z.string().optional(),
    inputSchema: z.record(z.unknown()),
    outputSchema: z.record(z.unknown()).optional(),
    annotations: z.record(z.unknown()).optional(),
    _meta: z.record(z.unknown()).optional(),
  })
  .passthrough();
export type McpTool = z.infer<typeof McpToolSchema>;

export const JsonRpcErrorSchema = z.object({
  code: z.number().int(),
  message: z.string(),
  data: z.unknown().optional(),
});
export type JsonRpcError = z.infer<typeof JsonRpcErrorSchema>;

export const ToolsListRequestSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcIdSchema,
  method: z.literal('tools/list'),
  params: z
    .object({
      cursor: z.string().optional(),
    })
    .optional(),
});
export type ToolsListRequest = z.infer<typeof ToolsListRequestSchema>;

export const ToolsListResultSchema = z.object({
  tools: z.array(McpToolSchema),
  nextCursor: z.string().optional(),
});
export type ToolsListResult = z.infer<typeof ToolsListResultSchema>;

export const ToolsCallRequestSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcIdSchema,
  method: z.literal('tools/call'),
  params: z.object({
    name: z.string().min(1),
    arguments: z.record(z.unknown()).optional(),
  }),
});
export type ToolsCallRequest = z.infer<typeof ToolsCallRequestSchema>;

export const McpContentItemSchema = z.union([
  z.object({
    type: z.literal('text'),
    text: z.string(),
  }),
  z.object({
    type: z.literal('image'),
    data: z.string(),
    mimeType: z.string(),
  }),
  z.object({
    type: z.literal('resource'),
    resource: z.record(z.unknown()),
  }),
]);
export type McpContentItem = z.infer<typeof McpContentItemSchema>;

export const ToolsCallResultSchema = z.object({
  content: z.array(McpContentItemSchema),
  isError: z.boolean().optional(),
});
export type ToolsCallResult = z.infer<typeof ToolsCallResultSchema>;

export const JsonRpcRequestSchema = z.discriminatedUnion('method', [
  ToolsListRequestSchema,
  ToolsCallRequestSchema,
]);
export type JsonRpcRequest = z.infer<typeof JsonRpcRequestSchema>;

export const JsonRpcSuccessResponseSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcIdSchema,
  result: z.union([ToolsListResultSchema, ToolsCallResultSchema, z.record(z.unknown())]),
});
export type JsonRpcSuccessResponse = z.infer<typeof JsonRpcSuccessResponseSchema>;

export const JsonRpcErrorResponseSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: JsonRpcIdSchema,
  error: JsonRpcErrorSchema,
});
export type JsonRpcErrorResponse = z.infer<typeof JsonRpcErrorResponseSchema>;

export const JsonRpcResponseSchema = z.union([
  JsonRpcSuccessResponseSchema,
  JsonRpcErrorResponseSchema,
]);
export type JsonRpcResponse = z.infer<typeof JsonRpcResponseSchema>;
