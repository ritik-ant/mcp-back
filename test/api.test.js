import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { readConfig } from "../src/config.js";
import { createApp } from "../src/index.js";

const ISSUER = "http://localhost:4000";
const APP = "http://localhost:3000";
const REDIRECT = "http://127.0.0.1:9999/cb";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shop-"));
let counter = 0;

async function boot(env = {}, fetchImpl) {
  const config = readConfig({ DATA_FILE: path.join(dir, `${counter++}.json`), BCRYPT_ROUNDS: "4", ...env });
  const server = createApp({ config, fetchImpl }).listen(0);
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = (p, opts = {}) => fetch(base + p, { redirect: "manual", ...opts });
  const json = (p, body, token, method = body ? "POST" : "GET") => call(p, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const form = (p, body, headers = {}) => call(p, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: body instanceof URLSearchParams ? body : new URLSearchParams(body),
  });
  return { call, json, form, close: () => { server.closeAllConnections(); server.close(); } };
}

const field = (html, name) => html.match(new RegExp(`name="${name}" value="([^"]+)"`))[1];

function pkce() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

async function authorize(s, { clientId, redirect = REDIRECT, scope, session, grant, decision = "allow" }) {
  const { verifier, challenge } = pkce();
  const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: challenge, code_challenge_method: "S256", state: "xyz", ...(scope ? { scope } : {}) });
  let res = await s.call(`/oauth/authorize?${q}`, { headers: session ? { cookie: session } : {} });
  let html = await res.text();
  if (!session) {
    res = await s.form("/oauth/signup", { request: field(html, "request"), csrf: field(html, "csrf"), name: "Asha", email: `u${counter++}@example.com`, password: "correct-horse" });
    session = res.headers.get("set-cookie").split(";")[0];
    html = await res.text();
  }
  if (res.status === 200) {
    const body = new URLSearchParams({ request: field(html, "request"), csrf: field(html, "csrf"), decision });
    for (const g of grant || scope.split(" ")) body.append("scope", g);
    res = await s.form("/oauth/consent", body, { cookie: session });
  }
  assert.equal(res.status, 303);
  const loc = new URL(res.headers.get("location"));
  return { loc, verifier, session, exchange: (extra = {}) => s.form("/oauth/token", { grant_type: "authorization_code", client_id: clientId, code: loc.searchParams.get("code"), redirect_uri: redirect, code_verifier: verifier, ...extra }) };
}

const web = async (s) => {
  const a = await authorize(s, { clientId: "northline-web", redirect: `${APP}/auth/callback` });
  return { ...(await (await a.exchange()).json()), session: a.session };
};
const register = async (s) => (await (await s.json("/oauth/register", { client_name: "Test Agent", redirect_uris: [REDIRECT] })).json()).client_id;
const agent = async (s, clientId, session, scope) => (await (await authorize(s, { clientId, session, scope })).exchange()).json();
const rpc = (s, token, method, params = {}) => s.json("/mcp", { jsonrpc: "2.0", id: 1, method, params }, token);
const tool = (s, token, name, args = {}) => rpc(s, token, "tools/call", { name, arguments: args });

after(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("oauth and mcp", () => {
  let s, user, clientId;
  before(async () => { s = await boot(); user = await web(s); clientId = await register(s); });
  after(() => s.close());

  test("discovery and 401 challenge", async () => {
    const meta = await (await s.call("/.well-known/oauth-authorization-server")).json();
    assert.deepEqual(meta.code_challenge_methods_supported, ["S256"]);
    const prm = await (await s.call("/.well-known/oauth-protected-resource/mcp")).json();
    assert.equal(prm.resource, `${ISSUER}/mcp`);
    const res = await rpc(s, null, "initialize");
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate"), /resource_metadata=/);
  });

  test("rejects unsafe requests", async () => {
    assert.equal((await s.json("/oauth/register", { redirect_uris: ["http://evil.com/cb"] })).status, 400);
    assert.equal((await s.json("/oauth/register", { redirect_uris: ["javascript:alert(1)"] })).status, 400);
    const q = (o) => s.call(`/oauth/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: REDIRECT, response_type: "code", code_challenge: pkce().challenge, code_challenge_method: "S256", ...o })}`);
    assert.equal((await q({ redirect_uri: "https://evil.com/cb" })).status, 400);
    const err = async (o) => new URL((await q(o)).headers.get("location")).searchParams.get("error");
    assert.equal(await err({ code_challenge_method: "plain" }), "invalid_request");
    assert.equal(await err({ response_type: "token" }), "unsupported_response_type");
    assert.equal(await err({ scope: "account:manage" }), "invalid_scope");
    assert.equal(await err({ resource: "https://other.example" }), "invalid_target");
    assert.equal((await s.form("/oauth/token", { grant_type: "password", client_id: clientId })).status, 400);
  });

  test("pkce, iss, code reuse", async () => {
    const a = await authorize(s, { clientId, session: user.session, scope: "products:read" });
    assert.equal(a.loc.searchParams.get("iss"), ISSUER);
    assert.equal(a.loc.searchParams.get("state"), "xyz");
    assert.equal((await a.exchange({ code_verifier: pkce().verifier })).status, 400);
    const t = await (await a.exchange()).json();
    assert.equal((await rpc(s, t.access_token, "ping")).status, 200);
    assert.equal((await a.exchange()).status, 400);
    assert.equal((await rpc(s, t.access_token, "ping")).status, 401);
  });

  test("refresh rotation and reuse detection", async () => {
    const t = await agent(s, clientId, user.session, "products:read");
    const refresh = (r, extra) => s.form("/oauth/token", { grant_type: "refresh_token", client_id: clientId, refresh_token: r, ...extra });
    assert.equal((await refresh(t.refresh_token, { scope: "products:write" })).status, 400);
    const t2 = await (await refresh(t.refresh_token)).json();
    assert.notEqual(t2.refresh_token, t.refresh_token);
    assert.equal((await refresh(t.refresh_token)).status, 400);
    assert.equal((await rpc(s, t2.access_token, "ping")).status, 401);
  });

  test("consent narrowing, denial, and scope enforcement", async () => {
    const denied = await authorize(s, { clientId, session: user.session, scope: "products:read", decision: "deny" });
    assert.equal(denied.loc.searchParams.get("error"), "access_denied");
    const a = await authorize(s, { clientId, session: user.session, scope: "products:read products:write", grant: ["products:read"] });
    const t = await (await a.exchange()).json();
    assert.equal(t.scope, "products:read");
    const found = await (await tool(s, t.access_token, "search_products", { query: "keyboard" })).json();
    assert.equal(found.result.structuredContent.products[0].name, "Mechanical keyboard");
    const blocked = await tool(s, t.access_token, "add_product", { name: "Nope", price: 10 });
    assert.equal(blocked.status, 403);
    assert.match(blocked.headers.get("www-authenticate"), /insufficient_scope.*products:read products:write/);
    assert.equal((await s.json("/api/grants", null, t.access_token)).status, 401);
    assert.equal((await rpc(s, user.access_token, "ping")).status, 401);
  });

  test("products and grant revocation", async () => {
    const t = await agent(s, clientId, user.session, "products:read products:write payments:create");
    const added = (await (await tool(s, t.access_token, "add_product", { name: "Brass telescope", price: 1200, stock: 2 })).json()).result.structuredContent.product;
    const found = await (await s.json("/api/products?query=telescope&maxPrice=1500")).json();
    assert.equal(found.products[0].id, added.id);
    const other = await web(s);
    assert.equal((await s.json(`/api/products/${added.id}`, { price: 5 }, other.access_token, "PATCH")).status, 403);
    assert.equal((await s.json("/api/products", { name: "Bad", price: -1 }, user.access_token)).status, 400);
    const pay = (await (await tool(s, t.access_token, "create_checkout", { productId: added.id })).json()).result;
    assert.equal(pay.isError, true);
    const { grants } = await (await s.json("/api/grants", null, user.access_token)).json();
    await s.json(`/api/grants/${grants[0].id}`, null, user.access_token, "DELETE");
    assert.equal((await rpc(s, t.access_token, "ping")).status, 401);
  });
});

const sign = (k, v) => createHmac("sha256", k).update(v).digest("hex");

for (const provider of ["razorpay", "stripe"]) {
  test(`${provider} checkout, verification, and webhook`, async () => {
    const links = {};
    const fake = async (url, opts) => {
      if (opts.method === "POST") {
        const lid = `link_${Object.keys(links).length}`;
        if (provider === "razorpay") {
          const b = JSON.parse(opts.body);
          links[lid] = { id: lid, short_url: "https://rzp.io/x", status: "created", amount: b.amount, amount_paid: 0, currency: b.currency, reference_id: b.reference_id };
        } else {
          const b = new URLSearchParams(opts.body);
          links[lid] = { id: lid, url: "https://checkout.stripe.com/x", status: "open", payment_status: "unpaid", amount_total: b.get("line_items[0][price_data][unit_amount]") * b.get("line_items[0][quantity]"), currency: b.get("line_items[0][price_data][currency]"), client_reference_id: b.get("client_reference_id") };
        }
        return Response.json(links[lid]);
      }
      return Response.json(links[url.split("/").pop()]);
    };
    const pay = (l) => Object.assign(l, provider === "razorpay" ? { status: "paid", amount_paid: l.amount } : { payment_status: "paid", payment_intent: "pi_1" });
    const env = provider === "razorpay"
      ? { RAZORPAY_KEY_ID: "rzp_test_x", RAZORPAY_KEY_SECRET: "s", RAZORPAY_WEBHOOK_SECRET: "wh" }
      : { STRIPE_SECRET_KEY: "sk_test_x", STRIPE_WEBHOOK_SECRET: "wh" };
    const s = await boot(env, fake);
    try {
      const { access_token: tok } = await web(s);
      const { product } = await (await s.json("/api/products", { name: "Mug", price: 250, stock: 5 }, tok)).json();
      const buy = async () => (await (await s.json("/api/checkout", { productId: product.id, quantity: 2, price: 1 }, tok)).json()).order;
      const first = await buy();
      assert.equal(first.amount, 500);
      const status = async (o) => (await (await s.json(`/api/orders/${o.id}`, null, tok)).json()).order.status;
      assert.equal(await status(first), "pending");
      pay(links.link_0);
      assert.equal(await status(first), "paid");

      const second = await buy();
      pay(links.link_1);
      const body = JSON.stringify(provider === "razorpay"
        ? { event: "payment_link.paid", payload: { payment_link: { entity: links.link_1 } } }
        : { type: "checkout.session.completed", data: { object: links.link_1 } });
      const t = Math.floor(Date.now() / 1000);
      const hook = (key) => s.call(`/webhooks/${provider}`, { method: "POST", body, headers: { "content-type": "application/json", ...(provider === "razorpay" ? { "x-razorpay-signature": sign(key, body) } : { "stripe-signature": `t=${t},v1=${sign(key, `${t}.${body}`)}` }) } });
      assert.equal((await hook("wrong")).status, 400);
      assert.equal((await hook("wh")).status, 200);
      assert.equal((await hook("wh")).status, 200);
      const { orders } = await (await s.json("/api/orders", null, tok)).json();
      assert.equal(orders.find((o) => o.id === second.id).status, "paid");
      assert.equal((await (await s.json(`/api/products/${product.id}`)).json()).product.stock, 1);
    } finally {
      s.close();
    }
  });
}
