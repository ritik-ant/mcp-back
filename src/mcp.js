import fs from "node:fs";
import { ApiError } from "./util.js";

const read = (name) => JSON.parse(fs.readFileSync(new URL(`../protocol/${name}`, import.meta.url), "utf8"));
export const toolsDocument = read("mcp-tools.json");
export const serverCard = read("server-card.json");

const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });
const ok = (id, result) => ({ jsonrpc: "2.0", id, result });

export function createMcp({ shop, payments, challenge }) {
  const handlers = {
    get_access: (auth) => ({
      access: { name: auth.user.name, client: auth.grant.clientName, scopes: auth.scopes, payments: payments.info },
    }),
    search_products: (auth, a) => shop.search(a, auth.user.id),
    get_product: (auth, a) => shop.get(a.productId, auth.user.id),
    add_product: (auth, a) => shop.add(auth.user.id, a),
    update_product: (auth, { productId, ...rest }) => shop.update(auth.user.id, productId, rest),
    create_checkout: (auth, a) => shop.checkout(auth, a),
    list_orders: (auth) => shop.listOrders(auth.user.id),
    get_order: (auth, a) => shop.getOrder(auth.user.id, a.orderId),
  };

  const tools = toolsDocument.tools.map(({ requiredScope, ...tool }) => ({
    ...tool,
    _meta: { "northline/requiredScope": requiredScope },
  }));

  return async function handle(req, res, auth) {
    const version = req.get("mcp-protocol-version");
    if (version && !serverCard.supportedProtocolVersions.includes(version)) {
      return res.status(400).json(rpcError(req.body?.id, -32600, "Unsupported MCP-Protocol-Version"));
    }
    const msg = req.body;
    if (!msg || Array.isArray(msg) || msg.jsonrpc !== "2.0") {
      return res.status(400).json(rpcError(null, -32600, "Invalid Request"));
    }
    if (msg.id === undefined || msg.method === undefined) return res.status(202).end();
    const { id, method, params = {} } = msg;

    switch (method) {
      case "initialize":
        return res.json(ok(id, {
          protocolVersion: serverCard.supportedProtocolVersions.includes(params.protocolVersion)
            ? params.protocolVersion : serverCard.protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: serverCard.serverInfo,
          instructions: serverCard.instructions,
        }));
      case "ping":
        return res.json(ok(id, {}));
      case "tools/list":
        return res.json(ok(id, { tools }));
      case "tools/call": {
        const tool = toolsDocument.tools.find((t) => t.name === params.name);
        if (!tool) return res.json(rpcError(id, -32602, `Unknown tool: ${params.name}`));
        if (tool.requiredScope && !auth.scopes.includes(tool.requiredScope)) {
          const message = `${tool.name} requires the ${tool.requiredScope} scope.`;
          // Ask for the existing scopes too, so a step-up keeps current access.
          const needed = [...new Set([...auth.scopes, tool.requiredScope])].join(" ");
          res.setHeader("WWW-Authenticate", challenge({ error: "insufficient_scope", description: message, scope: needed }));
          return res.status(403).json({
            ...rpcError(id, -32003, message),
            error: { code: -32003, message, data: { error: "insufficient_scope", requiredScope: tool.requiredScope } },
          });
        }
        const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
        try {
          const result = await handlers[tool.name](auth, args);
          return res.json(ok(id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result }));
        } catch (error) {
          if (!(error instanceof ApiError)) console.error(error);
          const text = error instanceof ApiError ? error.message : "The tool failed.";
          return res.json(ok(id, { content: [{ type: "text", text }], isError: true }));
        }
      }
      default:
        return res.json(rpcError(id, -32601, `Method not found: ${method}`));
    }
  };
}
