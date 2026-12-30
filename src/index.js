import path from "node:path";
import { pathToFileURL } from "node:url";
import bcrypt from "bcryptjs";
import express from "express";
import { loadEnvFile, readConfig } from "./config.js";
import { createMcp, serverCard, toolsDocument } from "./mcp.js";
import { createOAuth, OAuthError } from "./oauth.js";
import { consentPage, errorPage, loginPage } from "./pages.js";
import { createPayments } from "./payments.js";
import { ACCOUNT_SCOPE, AGENT_SCOPES } from "./scopes.js";
import { createShop } from "./shop.js";
import { openStore } from "./store.js";
import { ApiError, id, nowIso, rateLimiter, safeEqual, secret, sha256, str } from "./util.js";

const SESSION_TTL = 7 * 86400_000;
const wrap = (fn) => (req, res, next) => Promise.resolve().then(() => fn(req, res, next)).catch(next);
const bearer = (req) => (req.get("authorization") || "").match(/^Bearer\s+(\S+)$/i)?.[1] || "";

function cookie(req, name) {
  for (const part of (req.get("cookie") || "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return "";
}

export function createApp({ config = readConfig(), fetchImpl } = {}) {
  const store = openStore(config);
  const { data, save } = store;
  const oauth = createOAuth(config, store);
  const payments = createPayments(config, fetchImpl);
  const shop = createShop(config, store, payments);
  const dummyHash = bcrypt.hashSync(secret(), config.bcryptRounds);
  const loginLimit = rateLimiter(20, 15 * 60_000);
  const registerLimit = rateLimiter(30, 60 * 60_000);
  const cookieName = config.secureCookies ? "__Host-nl_session" : "nl_session";

  const app = express();
  app.disable("x-powered-by");
  if (config.production) app.set("trust proxy", 1);

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    const origin = req.get("origin");
    const p = req.path;
    // These endpoints use bearer tokens or client credentials only, never cookies.
    const open = p.startsWith("/.well-known/") || p.startsWith("/protocol/") ||
      ["/mcp", "/oauth/token", "/oauth/register", "/oauth/revoke"].includes(p);
    const local = !config.production && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin || "");
    const allowed = open || config.corsOrigins.includes(origin) || local;
    if (origin && allowed) {
      res.setHeader("Access-Control-Allow-Origin", open ? "*" : origin);
      if (!open) res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-ID");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
      res.setHeader("Access-Control-Expose-Headers", "WWW-Authenticate, MCP-Protocol-Version, Mcp-Session-Id");
    }
    if (req.method === "OPTIONS") return res.sendStatus(origin && !allowed ? 403 : 204);
    if (origin && !allowed && p.startsWith("/api/")) return res.status(403).json({ error: "Origin not allowed." });
    next();
  });

  app.post("/webhooks/:provider", express.raw({ type: "*/*", limit: "1mb" }), wrap((req, res) => {
    res.json(shop.webhook(req.params.provider, req.body, req.headers));
  }));

  app.use(express.json({ limit: "200kb" }));
  app.use(express.urlencoded({ extended: false, limit: "50kb" }));

  app.get("/health", (_req, res) => res.json({ ok: true }));

  // Discovery
  app.get("/.well-known/oauth-authorization-server", (_req, res) => res.json(oauth.metadata()));
  app.get(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"], (_req, res) =>
    res.json(oauth.resourceMetadata()));
  app.get("/.well-known/mcp/server-card.json", (_req, res) => res.json(serverCard));
  app.get("/protocol/mcp-tools.json", (_req, res) => res.json(toolsDocument));

  // Authorization server UI
  const setSession = (res, value, maxAge) =>
    res.cookie(cookieName, value, { httpOnly: true, sameSite: "lax", secure: config.secureCookies, path: "/", maxAge });

  function sessionUser(req) {
    const value = cookie(req, cookieName);
    if (!value) return null;
    const session = data.sessions.find((s) => s.hash === sha256(value) && s.expiresAt > Date.now());
    return session ? data.users.find((u) => u.id === session.userId) : null;
  }

  function startSession(res, user) {
    const value = secret();
    data.sessions.push({ hash: sha256(value), userId: user.id, expiresAt: Date.now() + SESSION_TTL });
    save();
    setSession(res, value, SESSION_TTL);
  }

  function endSession(req, res) {
    const hash = sha256(cookie(req, cookieName));
    data.sessions = data.sessions.filter((s) => s.hash !== hash);
    save();
    setSession(res, "", 0);
  }

  function page(res, html, status = 200) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
    res.status(status).type("html").send(html);
  }

  function proceed(res, request, user, mode) {
    const client = oauth.findClient(request.clientId);
    if (!client) return page(res, errorPage("This application is no longer registered."), 400);
    if (!user) return page(res, loginPage({ request, client, mode: mode || request.mode }));
    if (client.firstParty) return res.redirect(303, oauth.approve(request, user.id, request.scopes));
    page(res, consentPage({ request, client, user }));
  }

  function postedRequest(req, res) {
    const origin = req.get("origin");
    const request = oauth.findRequest(str(req.body?.request));
    if ((origin && origin !== config.issuer) || (request && !safeEqual(str(req.body.csrf), request.csrf))) {
      page(res, errorPage("This form could not be verified. Start again."), 403);
      return null;
    }
    if (!request) page(res, errorPage("This sign-in request expired. Go back and start again."), 400);
    return request;
  }

  app.get("/oauth/authorize", (req, res) => {
    try {
      const { request, redirect } = oauth.startAuthorization(req.query);
      if (redirect) return res.redirect(302, redirect);
      proceed(res, request, sessionUser(req));
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;
      page(res, errorPage(error.message), 400);
    }
  });

  app.get("/oauth/continue", (req, res) => {
    const request = oauth.findRequest(str(req.query.request));
    if (!request) return page(res, errorPage("This sign-in request expired. Go back and start again."), 400);
    proceed(res, request, sessionUser(req), req.query.screen === "signup" ? "signup" : "login");
  });

  for (const mode of ["login", "signup"]) {
    app.post(`/oauth/${mode}`, wrap(async (req, res) => {
      const request = postedRequest(req, res);
      if (!request) return;
      const client = oauth.findClient(request.clientId);
      const email = str(req.body.email).toLowerCase();
      const name = str(req.body.name);
      const password = typeof req.body.password === "string" ? req.body.password : "";
      const fail = (error, status = 400) =>
        page(res, loginPage({ request, client, mode, error, values: { email, name } }), status);

      if (!loginLimit(`${req.ip}`) || !loginLimit(`email:${email}`)) {
        return fail("Too many attempts. Try again in 15 minutes.", 429);
      }
      let user;
      if (mode === "signup") {
        if (!name || name.length > 80) return fail("Enter your name.");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 200) return fail("Enter a valid email address.");
        if (password.length < 8 || Buffer.byteLength(password) > 72) return fail("Password must be 8 to 72 characters.");
        const passwordHash = await bcrypt.hash(password, config.bcryptRounds);
        if (data.users.some((u) => u.email === email)) return fail("An account with this email already exists.", 409);
        user = { id: id("usr"), name, email, passwordHash, createdAt: nowIso() };
        data.users.push(user);
      } else {
        user = data.users.find((u) => u.email === email);
        const valid = await bcrypt.compare(password, user?.passwordHash || dummyHash);
        if (!user || !valid) return fail("Incorrect email or password.", 401);
      }
      if (!oauth.findRequest(request.id)) return page(res, errorPage("This sign-in request was already used."), 400);
      startSession(res, user);
      proceed(res, request, user);
    }));
  }

  app.post("/oauth/switch", (req, res) => {
    const request = postedRequest(req, res);
    if (!request) return;
    endSession(req, res);
    proceed(res, request, null, "login");
  });

  app.post("/oauth/consent", (req, res) => {
    const request = postedRequest(req, res);
    if (!request) return;
    const user = sessionUser(req);
    if (!user) return proceed(res, request, null);
    if (req.body.decision !== "allow") return res.redirect(303, oauth.deny(request));
    const chosen = [].concat(req.body.scope || []);
    try {
      res.redirect(303, oauth.approve(request, user.id, chosen));
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;
      page(res, consentPage({ request, client: oauth.findClient(request.clientId), user, error: error.message }), 400);
    }
  });

  app.get("/oauth/logout", (req, res) => {
    endSession(req, res);
    res.redirect(303, `${config.appUrl}/`);
  });

  // OAuth machine endpoints
  const oauthJson = (fn, status = 200) => (req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    try {
      res.status(status).json(fn(req) ?? {});
    } catch (error) {
      if (!(error instanceof OAuthError)) return next(error);
      res.status(error.status).json({ error: error.error, error_description: error.message });
    }
  };
  app.post("/oauth/register", oauthJson((req) => {
    if (!registerLimit(req.ip)) throw new OAuthError("temporarily_unavailable", "Too many registrations.", 429);
    return oauth.register(req.body || {});
  }, 201));
  app.post("/oauth/token", oauthJson((req) => oauth.exchange(req.body || {}, req.get("authorization"))));
  app.post("/oauth/revoke", oauthJson((req) => oauth.revoke(req.body || {}, req.get("authorization"))));

  // MCP resource server
  function challenge({ error, description, scope }) {
    const parts = [`resource_metadata="${config.issuer}/.well-known/oauth-protected-resource/mcp"`];
    if (error) parts.push(`error="${error}"`);
    if (description) parts.push(`error_description="${description}"`);
    if (scope) parts.push(`scope="${scope}"`);
    return `Bearer ${parts.join(", ")}`;
  }
  const mcp = createMcp({ shop, payments, challenge });

  app.all("/mcp", wrap(async (req, res) => {
    const token = bearer(req);
    const auth = oauth.verify(token, config.mcpResource);
    if (!auth) {
      res.setHeader("WWW-Authenticate", challenge({
        ...(token ? { error: "invalid_token", description: "The access token is invalid or expired." } : {}),
        scope: Object.keys(AGENT_SCOPES).join(" "),
      }));
      return res.status(401).json({ error: token ? "invalid_token" : "unauthorized" });
    }
    if (req.method !== "POST") return res.status(405).set("Allow", "POST").json({ error: "Method not allowed." });
    await mcp(req, res, auth);
  }));

  // Website API
  const api = express.Router();
  api.use((req, _res, next) => {
    const token = bearer(req);
    req.auth = token ? oauth.verify(token, config.apiResource) : null;
    if (token && !req.auth) return next(new ApiError(401, "Your session expired. Sign in again.", "invalid_token"));
    next();
  });
  app.use("/api", (_req, res, next) => { res.setHeader("Cache-Control", "no-store"); next(); }, api);

  const need = (scope, fn, status = 200) => wrap(async (req, res) => {
    if (!req.auth) throw new ApiError(401, "Sign in to continue.", "unauthorized");
    if (scope && !req.auth.scopes.includes(scope)) throw new ApiError(403, `Missing scope ${scope}.`, "insufficient_scope");
    res.status(status).json(await fn(req));
  });

  api.get("/config", (_req, res) => res.json({
    issuer: config.issuer,
    mcpUrl: config.mcpResource,
    payments: payments.info,
    scopes: Object.entries(AGENT_SCOPES).map(([scope, info]) => ({ scope, ...info })),
    tools: toolsDocument.tools.map(({ name, title, requiredScope, inputSchema }) => ({ name, title, requiredScope, inputSchema })),
  }));
  api.get("/products", wrap((req, res) => res.json(shop.search(req.query, req.auth?.user.id))));
  api.get("/products/:id", wrap((req, res) => res.json(shop.get(req.params.id, req.auth?.user.id))));
  api.post("/products", need("products:write", (req) => shop.add(req.auth.user.id, req.body), 201));
  api.patch("/products/:id", need("products:write", (req) => shop.update(req.auth.user.id, req.params.id, req.body)));
  api.delete("/products/:id", need("products:write", (req) => shop.remove(req.auth.user.id, req.params.id)));
  api.get("/me", need(null, ({ auth: { user } }) => ({ user: { id: user.id, name: user.name, email: user.email } })));
  api.post("/checkout", need("payments:create", (req) => shop.checkout(req.auth, req.body), 201));
  api.get("/orders", need("orders:read", (req) => shop.listOrders(req.auth.user.id)));
  api.get("/orders/:id", need("orders:read", (req) => shop.getOrder(req.auth.user.id, req.params.id)));
  api.get("/grants", need(ACCOUNT_SCOPE, (req) => ({ grants: oauth.listGrants(req.auth.user.id) })));
  api.delete("/grants/:id", need(ACCOUNT_SCOPE, (req) => {
    if (!oauth.revokeUserGrant(req.auth.user.id, req.params.id)) throw new ApiError(404, "Connection not found.");
    return { revoked: true };
  }));

  app.use((_req, res) => res.status(404).json({ error: "Not found." }));
  app.use((error, req, res, _next) => {
    if (error instanceof ApiError) return res.status(error.status).json({ error: error.message, code: error.code });
    if (error instanceof SyntaxError || error.type === "entity.parse.failed") {
      if (req.path === "/mcp") return res.status(400).json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return res.status(400).json({ error: "Request body must be valid JSON." });
    }
    if (error.status >= 400 && error.status < 500) return res.status(error.status).json({ error: "Invalid request." });
    console.error(error);
    res.status(500).json({ error: "Something went wrong." });
  });

  return app;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  loadEnvFile();
  const config = readConfig();
  createApp({ config }).listen(config.port, "0.0.0.0", () => {
    console.log(`Northline Market API on ${config.issuer} (MCP: ${config.mcpResource})`);
    console.log(config.payments.provider
      ? `Payments: ${config.payments.provider} (${config.payments.live ? "LIVE" : "test"} mode, ${config.payments.currency})`
      : "Payments disabled: set Razorpay or Stripe keys in backend/.env");
  });
}
