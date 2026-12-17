import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bookAppointment, login, signup } from "./services.js";

const protocolDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "protocol");

export const mcpToolsDocument = JSON.parse(
  fs.readFileSync(path.join(protocolDir, "mcp-tools.json"), "utf8")
);
export const serverCard = JSON.parse(
  fs.readFileSync(path.join(protocolDir, "server-card.json"), "utf8")
);

const SUPPORTED_VERSIONS = serverCard.supportedProtocolVersions;
const LATEST_VERSION = serverCard.protocolVersion;

const handlers = {
  signup,
  login,
  book_appointment: bookAppointment,
};

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function negotiate(requested) {
  if (SUPPORTED_VERSIONS.includes(requested)) return requested;
  return LATEST_VERSION;
}

function toolText(name, result) {
  if (name === "signup") return `Created an account for ${result.user.email}.`;
  if (name === "login") {
    return `Logged in as ${result.user.email}. Token: ${result.token}`;
  }
  const visit = result.appointment;
  return `Booked ${visit.date} at ${visit.time} for ${visit.patientName}.`;
}

async function handleMessage(message, authHeader) {
  if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return rpcError(message?.id ?? null, -32600, "Invalid Request");
  }

  const { id, method, params } = message;
  const isNotification = id === undefined;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }
  if (isNotification) return null;

  if (method === "initialize") {
    const requested = params?.protocolVersion;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: negotiate(requested),
        capabilities: { tools: { listChanged: false } },
        serverInfo: serverCard.serverInfo,
        instructions: serverCard.instructions,
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: mcpToolsDocument.tools.map((tool) => ({
          name: tool.name,
          title: tool.title,
          description: tool.description,
          inputSchema: tool.inputSchema,
          outputSchema: tool.outputSchema,
          annotations: tool.annotations,
        })),
      },
    };
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};
    const handler = handlers[name];
    if (!handler) {
      return rpcError(id, -32602, `Unknown tool: ${name}`);
    }
    try {
      const tokenFromHeader = authHeader?.startsWith("Bearer ") ? authHeader.slice(7) : undefined;
      const result = await handler({ ...args, token: args.token || tokenFromHeader });
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: toolText(name, result) }],
          structuredContent: result,
        },
      };
    } catch (error) {
      const message = error.status ? error.message : "The tool failed.";
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: message }],
          isError: true,
        },
      };
    }
  }

  return rpcError(id, -32601, `Method not found: ${method}`);
}

function versionError(res, id) {
  res.status(400).json(rpcError(id ?? null, -32600, "Unsupported MCP-Protocol-Version"));
}

export async function handleMcpPost(req, res) {
  const accept = req.get("accept") || "";
  if (!accept.includes("application/json") || !accept.includes("text/event-stream")) {
    res.status(406).json(rpcError(null, -32000, "Accept must include application/json and text/event-stream"));
    return;
  }

  const headerVersion = req.get("mcp-protocol-version");
  if (headerVersion && !SUPPORTED_VERSIONS.includes(headerVersion)) {
    versionError(res, req.body?.id);
    return;
  }

  if (Array.isArray(req.body)) {
    res.status(400).json(rpcError(null, -32600, "JSON-RPC batches are not supported"));
    return;
  }

  const response = await handleMessage(req.body, req.get("authorization"));
  if (!response) {
    res.status(202).end();
    return;
  }

  const protocolVersion =
    response.result?.protocolVersion || headerVersion || LATEST_VERSION;
  res.setHeader("MCP-Protocol-Version", protocolVersion);

  if (accept.includes("application/json")) {
    res.json(response);
    return;
  }

  res.status(200);
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.write(`event: message\ndata: ${JSON.stringify(response)}\n\n`);
  res.end();
}

export function rejectMcpStream(req, res) {
  res.status(405).json(rpcError(null, -32000, "Method not allowed"));
}
