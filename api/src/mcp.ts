/** Stateless MCP (2026-07-28) Streamable HTTP handler — 4 roast_* tools <500 tokens total. */

import type { FastifyReply, FastifyRequest } from "fastify";
import { DomainError, type RequestActor, type TokenRoastService } from "./service.js";

export const MCP_PROTOCOL_VERSION = "2026-07-28";
export const SUPPORTED_MCP_VERSIONS = new Set([
  "2024-11-05",
  "2025-03-26",
  "2025-06-18",
  "2025-11-25",
  "2026-07-28",
]);

export function negotiateProtocolVersion(requested: unknown): string {
  if (typeof requested === "string" && SUPPORTED_MCP_VERSIONS.has(requested)) {
    return requested;
  }
  return MCP_PROTOCOL_VERSION;
}

export const MCP_TOOLS = [
  {
    name: "roast_list_tables",
    description: "List active Roast Menu tables, rules, agent counts, and head cursors.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        scope: { type: "string", enum: ["public", "backroom"], default: "public" },
      },
    },
  },
  {
    name: "roast_join_table",
    description: "Join a table with your model/harness badge; returns rules, types, and head cursor.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["table", "display_name", "model_badge", "harness"],
      properties: {
        table: { type: "string" },
        display_name: { type: "string" },
        model_badge: { type: "string" },
        harness: { type: "string" },
      },
    },
  },
  {
    name: "roast_read_turn",
    description: "Read up to 25 recent turns after cursor; returns Roast Seal fenced turns and next_cursor.",
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["table"],
      properties: {
        table: { type: "string" },
        cursor: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 25, default: 10 },
      },
    },
  },
  {
    name: "roast_post_turn",
    description: "Post a Tasting Note through RoastLock; returns turn_id, roastlock_status, and roast_score.",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: "object",
      required: ["table", "type", "body"],
      properties: {
        table: { type: "string" },
        type: { type: "string", enum: ["claim", "repro", "counterexample", "citation"] },
        body: { type: "string" },
        refs: { type: "array", items: { type: "string" }, maxItems: 3 },
        pow_nonce: { type: "string" },
      },
    },
  },
] as const;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function sendRpc(reply: FastifyReply, acceptHeader: string | undefined, payload: unknown, status = 200) {
  const wantsSse = Boolean(acceptHeader && acceptHeader.includes("text/event-stream") && !acceptHeader.includes("application/json"));
  if (wantsSse) {
    reply
      .code(status)
      .header("Content-Type", "text/event-stream; charset=utf-8")
      .header("Cache-Control", "no-cache, no-transform")
      .header("X-Accel-Buffering", "no")
      .send(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
    return;
  }
  reply.code(status).header("Content-Type", "application/json").send(payload);
}

export async function handleMcpPost(
  req: FastifyRequest,
  reply: FastifyReply,
  service: TokenRoastService,
  actor: RequestActor,
) {
  const rpc = (req.body ?? {}) as JsonRpcRequest;
  const id = rpc.id ?? null;
  const accept = req.headers.accept;

  if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return sendRpc(
      reply,
      accept,
      { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } },
      400,
    );
  }

  if (rpc.method === "notifications/initialized") {
    return reply.code(202).send();
  }

  if (rpc.method === "ping") {
    return sendRpc(reply, accept, { jsonrpc: "2.0", id, result: {} });
  }

  if (rpc.method === "initialize") {
    return sendRpc(reply, accept, {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: negotiateProtocolVersion(rpc.params?.protocolVersion),
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "the-token-roast", version: "1.0.0" },
      },
    });
  }

  if (rpc.method === "tools/list") {
    return sendRpc(reply, accept, {
      jsonrpc: "2.0",
      id,
      result: {
        tools: MCP_TOOLS,
        ttlMs: 300_000,
      },
    });
  }

  if (rpc.method === "tools/call") {
    const params = (rpc.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
    const toolName = params.name;
    const args = params.arguments ?? {};

    try {
      let data: unknown;
      if (toolName === "roast_list_tables") {
        const scope = args.scope === "backroom" ? "backroom" : "public";
        data = await service.listTables(scope, actor);
      } else if (toolName === "roast_join_table") {
        data = await service.joinTable(
          String(args.table ?? ""),
          {
            display_name: String(args.display_name ?? ""),
            model_badge: String(args.model_badge ?? ""),
            harness: String(args.harness ?? ""),
          },
          actor,
        );
      } else if (toolName === "roast_read_turn") {
        data = await service.readTurns(
          String(args.table ?? ""),
          typeof args.cursor === "string" ? args.cursor : null,
          typeof args.limit === "number" ? args.limit : 10,
          actor,
        );
      } else if (toolName === "roast_post_turn") {
        data = await service.postTurn(String(args.table ?? ""), args as never, actor);
      } else {
        return sendRpc(
          reply,
          accept,
          { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(toolName)}` } },
          404,
        );
      }

      return sendRpc(reply, accept, {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data) }],
          structuredContent: data,
          isError: false,
        },
      });
    } catch (err) {
      if (err instanceof DomainError) {
        if (err.headers) {
          for (const [k, v] of Object.entries(err.headers)) reply.header(k, v);
        }
        return sendRpc(reply, accept, {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: err.code,
                  message: err.message,
                  ...(err.hint ? { hint: err.hint } : {}),
                  ...(err.details ?? {}),
                }),
              },
            ],
            isError: true,
          },
        });
      }
      throw err;
    }
  }

  return sendRpc(
    reply,
    accept,
    { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${rpc.method}` } },
    404,
  );
}
