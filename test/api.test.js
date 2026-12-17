import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
process.env.DATA_FILE = path.join(mkdtempSync(path.join(tmpdir(), "northline-")), "store.json");
process.env.JWT_SECRET = "test-secret";
process.env.CORS_ORIGIN = "http://localhost:3000";
process.env.NODE_ENV = "test";

const { createApp } = await import("../src/index.js");

const mcpTools = JSON.parse(readFileSync(path.join(root, "backend/protocol/mcp-tools.json"), "utf8"));
const webmcpTools = JSON.parse(readFileSync(path.join(root, "frontend/protocol/webmcp-tools.json"), "utf8"));
const serverCard = JSON.parse(readFileSync(path.join(root, "backend/protocol/server-card.json"), "utf8"));

function listen(app) {
  const server = app.listen(0, "127.0.0.1");
  return new Promise((resolve, reject) => {
    server.once("listening", () => resolve(server));
    server.once("error", reject);
  });
}

async function withServer(fn) {
  const server = await listen(createApp());
  const { port } = server.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

async function mcp(base, body, headers = {}) {
  const response = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2025-11-25",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : null };
}

test("protocol files expose signup, login, and booking only where requested", () => {
  assert.deepEqual(
    mcpTools.tools.map((tool) => tool.name),
    ["signup", "login", "book_appointment"]
  );
  assert.deepEqual(
    webmcpTools.tools.map((tool) => tool.name),
    ["login", "book_appointment"]
  );
  assert.equal(webmcpTools.tools.find((tool) => tool.name === "login").page, "/login");
  assert.equal(webmcpTools.tools.find((tool) => tool.name === "book_appointment").page, "/dashboard");
  assert.equal(serverCard.tools, undefined);
  assert.equal(serverCard.transport.endpoint, "/mcp");
});

test("accounts, appointments, directory, and MCP tools", async () => {
  await withServer(async (base) => {
    const evil = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { origin: "https://evil.example", "content-type": "application/json" },
      body: JSON.stringify({ email: "a@b.co", password: "secret12" }),
    });
    assert.equal(evil.status, 403);

    const created = await fetch(`${base}/api/signup`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Ada Lovelace", email: "Ada@Northline.test", password: "analytical" }),
    });
    const createdBody = await created.json();
    assert.equal(created.status, 201);
    assert.equal(createdBody.user.email, "ada@northline.test");
    assert.equal(createdBody.user.passwordHash, undefined);

    const loggedIn = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { origin: "http://localhost:3000", "content-type": "application/json" },
      body: JSON.stringify({ email: "ada@northline.test", password: "analytical" }),
    });
    const session = await loggedIn.json();
    assert.equal(loggedIn.status, 200);
    assert.equal(loggedIn.headers.get("access-control-allow-origin"), "http://localhost:3000");
    const auth = { authorization: `Bearer ${session.token}`, "content-type": "application/json" };

    const denied = await fetch(`${base}/api/users`);
    assert.equal(denied.status, 401);

    const booked = await fetch(`${base}/api/appointments`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        patientName: "Ada Lovelace",
        date: "2027-06-15",
        time: "09:30",
        reason: "Follow up",
      }),
    });
    assert.equal(booked.status, 201);

    const past = await fetch(`${base}/api/appointments`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        patientName: "Ada Lovelace",
        date: "2020-01-01",
        time: "09:30",
        reason: "Too late",
      }),
    });
    assert.equal(past.status, 400);

    const selfDelete = await fetch(`${base}/api/users/${session.user.id}`, { method: "DELETE", headers: auth });
    assert.equal(selfDelete.status, 403);

    const listed = await fetch(`${base}/api/tools-should-not-exist`, { headers: auth });
    assert.equal(listed.status, 404);

    const card = await fetch(`${base}/.well-known/mcp/server-card.json`);
    assert.equal(card.status, 200);
    assert.equal((await card.json()).transport.type, "streamable-http");

    const missingAccept = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    });
    assert.equal(missingAccept.status, 406);

    const init = await mcp(base, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "test", version: "1.0.0" },
      },
    });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.protocolVersion, "2025-11-25");
    assert.deepEqual(Object.keys(init.body.result.capabilities), ["tools"]);

    const noted = await mcp(base, { jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(noted.status, 202);
    assert.equal(noted.body, null);

    const tools = await mcp(base, { jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.deepEqual(
      tools.body.result.tools.map((tool) => tool.name),
      ["signup", "login", "book_appointment"]
    );

    const blocked = await mcp(base, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_users", arguments: {} },
    });
    assert.equal(blocked.body.error.code, -32602);

    const signed = await mcp(base, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "signup",
        arguments: { name: "Grace Hopper", email: "grace@northline.test", password: "compiler" },
      },
    });
    assert.equal(signed.body.result.isError, undefined);
    assert.equal(signed.body.result.structuredContent.user.email, "grace@northline.test");

    const agentLogin = await mcp(base, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "login",
        arguments: { email: "grace@northline.test", password: "compiler" },
      },
    });
    const agentToken = agentLogin.body.result.structuredContent.token;
    assert.equal(typeof agentToken, "string");

    const agentBook = await mcp(base, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "book_appointment",
        arguments: {
          token: agentToken,
          patientName: "Grace Hopper",
          date: "2027-07-01",
          time: "14:00",
          reason: "Annual visit",
        },
      },
    });
    assert.equal(agentBook.body.result.structuredContent.appointment.patientName, "Grace Hopper");

    const users = await fetch(`${base}/api/users`, { headers: auth });
    const directory = await users.json();
    assert.equal(users.status, 200);
    assert.equal(directory.users.length, 2);

    const grace = directory.users.find((user) => user.email === "grace@northline.test");
    const removed = await fetch(`${base}/api/users/${grace.id}`, { method: "DELETE", headers: auth });
    assert.equal(removed.status, 200);

    const after = await fetch(`${base}/api/users`, { headers: auth });
    const remaining = await after.json();
    assert.deepEqual(
      remaining.users.map((user) => user.email),
      ["ada@northline.test"]
    );
  });
});
