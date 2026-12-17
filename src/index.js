import path from "node:path";
import { pathToFileURL } from "node:url";
import express from "express";
import {
  ApiError,
  bookAppointment,
  currentUser,
  deleteUser,
  listAppointments,
  listUsers,
  login,
  signup,
} from "./services.js";
import { handleMcpPost, mcpToolsDocument, rejectMcpStream, serverCard } from "./mcp.js";

function allowedOrigins() {
  return (process.env.CORS_ORIGIN || "http://localhost:3000")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function originAllowed(origin) {
  if (!origin) return true;
  const configured = allowedOrigins();
  if (configured.includes("*") || configured.includes(origin)) return true;
  if (process.env.NODE_ENV !== "production" && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) {
    return true;
  }
  return false;
}

function bearer(req) {
  const header = req.get("authorization") || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}

function asyncRoute(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res)).catch(next);
  };
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    const origin = req.get("origin");
    if (origin && originAllowed(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID"
      );
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
      res.setHeader("Access-Control-Expose-Headers", "MCP-Protocol-Version");
    }
    if (req.method === "OPTIONS") {
      res.sendStatus(origin && !originAllowed(origin) ? 403 : 204);
      return;
    }
    if (origin && !originAllowed(origin)) {
      res.status(403).json({ error: "Origin not allowed." });
      return;
    }
    next();
  });

  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true });
  });

  app.get("/.well-known/mcp/server-card.json", (_req, res) => {
    res.json(serverCard);
  });

  app.get("/protocol/mcp-tools.json", (_req, res) => {
    res.json(mcpToolsDocument);
  });

  app.post("/mcp", asyncRoute(handleMcpPost));
  app.get("/mcp", rejectMcpStream);
  app.delete("/mcp", rejectMcpStream);

  app.use("/api", (_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  app.post(
    "/api/signup",
    asyncRoute(async (req, res) => {
      res.status(201).json(await signup(req.body || {}));
    })
  );

  app.post(
    "/api/login",
    asyncRoute(async (req, res) => {
      res.json(await login(req.body || {}));
    })
  );

  app.get(
    "/api/me",
    asyncRoute(async (req, res) => {
      res.json(await currentUser(bearer(req)));
    })
  );

  app.get(
    "/api/appointments",
    asyncRoute(async (req, res) => {
      res.json(await listAppointments(bearer(req)));
    })
  );

  app.post(
    "/api/appointments",
    asyncRoute(async (req, res) => {
      res.status(201).json(await bookAppointment({ ...(req.body || {}), token: bearer(req) }));
    })
  );

  app.get(
    "/api/users",
    asyncRoute(async (req, res) => {
      res.json(await listUsers(bearer(req)));
    })
  );

  app.delete(
    "/api/users/:id",
    asyncRoute(async (req, res) => {
      res.json(await deleteUser({ token: bearer(req), userId: req.params.id }));
    })
  );

  app.use((_req, res) => {
    res.status(404).json({ error: "Not found." });
  });

  app.use((error, req, res, _next) => {
    if (error?.type === "entity.parse.failed") {
      if (req.path === "/mcp") {
        res.status(400).json({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
        return;
      }
      res.status(400).json({ error: "Request body must be JSON." });
      return;
    }
    if (error instanceof ApiError) {
      res.status(error.status).json({ error: error.message });
      return;
    }
    console.error(error);
    res.status(500).json({ error: "Something went wrong." });
  });

  return app;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  if (process.env.NODE_ENV === "production" && !process.env.JWT_SECRET) {
    console.error("JWT_SECRET is required in production.");
    process.exit(1);
  }
  if (!process.env.JWT_SECRET) {
    console.warn("JWT_SECRET is not set. Using a development secret.");
  }
  const port = Number(process.env.PORT || 4000);
  createApp().listen(port, "0.0.0.0", () => {
    console.log(`Northline API listening on ${port}`);
  });
}
