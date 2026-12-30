import readline from "node:readline";
import { analyzeWorkspace } from "./analyzer.ts";
import { buildCoverageMatrix } from "./matrix.ts";

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export const MCP_TOOLS = [
  {
    name: "audit_billing_flow",
    description:
      "Statically audit a local workspace for Stripe, Polar.sh, Paddle, and Lemon Squeezy webhook, idempotency, revocation, and secret-exposure bugs (BG001-BG008).",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Absolute or relative workspace directory to scan." },
      },
      required: ["directory"],
    },
  },
  {
    name: "billing_entitlement_matrix",
    description:
      "Build a provider-by-provider Entitlement Coverage Matrix showing grant vs refund/dispute/cancellation revocation coverage.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Workspace directory to inspect." },
      },
      required: ["directory"],
    },
  },
];

export function handleMcpRequest(req: JsonRpcRequest): Record<string, unknown> | null {
  const id = req.id ?? null;
  if (req.method === "notifications/initialized") return null;

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "billingguard-mcp", version: "0.1.0" },
      },
    };
  }

  if (req.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = String(params.name ?? "");
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const dir = String(args.directory ?? ".");
    try {
      if (name === "audit_billing_flow") {
        const audit = analyzeWorkspace(dir);
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(audit, null, 2) }] },
        };
      }
      if (name === "billing_entitlement_matrix") {
        const audit = analyzeWorkspace(dir);
        const matrix = buildCoverageMatrix(audit);
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(matrix, null, 2) }] },
        };
      }
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
}

export function startStdioMcpServer(): void {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const res = handleMcpRequest(req);
      if (res) process.stdout.write(JSON.stringify(res) + "\n");
    } catch {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"
      );
    }
  });
}
