import { AGENT_SCOPES, DEFAULT_SCOPES, WEB_SCOPES } from "./scopes.js";
import { id, nowIso, safeEqual, secret, sha256, str } from "./util.js";

export const WEB_CLIENT_ID = "northline-web";
const CODE_TTL = 60_000;
const REQUEST_TTL = 15 * 60_000;

export class OAuthError extends Error {
  constructor(error, description, status = 400) {
    super(description);
    this.error = error;
    this.status = status;
  }
}

const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];
const BLOCKED_SCHEMES = ["javascript:", "data:", "file:", "vbscript:", "blob:", "about:", "ftp:", "ws:", "wss:"];

function parseUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

export function validRedirectUri(value) {
  if (typeof value !== "string" || value.length > 2000 || value.includes("#")) return false;
  const url = parseUrl(value);
  if (!url || url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  if (url.protocol === "http:") return LOOPBACK.includes(url.hostname);
  // Native app schemes such as cursor:// or com.example.app:/callback.
  return !BLOCKED_SCHEMES.includes(url.protocol) && /^[a-z][a-z0-9+.-]{2,}:$/.test(url.protocol);
}

export function redirectMatches(registered, requested) {
  if (registered.includes(requested)) return true;
  const want = parseUrl(requested);
  if (!want || want.protocol !== "http:" || !LOOPBACK.includes(want.hostname) || !validRedirectUri(requested)) {
    return false;
  }
  // RFC 8252 section 7.3: native apps may pick any loopback port.
  return registered.some((entry) => {
    const have = parseUrl(entry);
    return (
      have?.protocol === "http:" &&
      have.hostname === want.hostname &&
      have.pathname === want.pathname &&
      have.search === want.search
    );
  });
}

export function parseScopes(value) {
  return [...new Set(str(value).split(/\s+/).filter(Boolean))];
}

export function createOAuth(config, store) {
  const { data, save } = store;

  const webClient = {
    id: WEB_CLIENT_ID,
    name: "Northline Market",
    firstParty: true,
    redirectUris: [`${config.appUrl}/auth/callback`],
    authMethod: "none",
    scopes: WEB_SCOPES,
  };

  const findClient = (clientId) =>
    clientId === WEB_CLIENT_ID ? webClient : data.clients.find((c) => c.id === clientId);

  function metadata() {
    const at = (p) => `${config.issuer}${p}`;
    return {
      issuer: config.issuer,
      authorization_endpoint: at("/oauth/authorize"),
      token_endpoint: at("/oauth/token"),
      registration_endpoint: at("/oauth/register"),
      revocation_endpoint: at("/oauth/revoke"),
      scopes_supported: Object.keys(AGENT_SCOPES),
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      revocation_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      authorization_response_iss_parameter_supported: true,
      protected_resources: [config.mcpResource],
    };
  }

  function resourceMetadata() {
    return {
      resource: config.mcpResource,
      resource_name: "Northline Market MCP",
      authorization_servers: [config.issuer],
      scopes_supported: Object.keys(AGENT_SCOPES),
      bearer_methods_supported: ["header"],
      resource_documentation: `${config.appUrl}/agents`,
    };
  }

  function register(body = {}) {
    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > 10 || !uris.every(validRedirectUri)) {
      throw new OAuthError("invalid_redirect_uri", "redirect_uris must use https, http on loopback, or a native app scheme.");
    }
    const authMethod = body.token_endpoint_auth_method || "none";
    if (!["none", "client_secret_post", "client_secret_basic"].includes(authMethod)) {
      throw new OAuthError("invalid_client_metadata", "Unsupported token_endpoint_auth_method.");
    }
    const grants = Array.isArray(body.grant_types) ? body.grant_types : ["authorization_code", "refresh_token"];
    if (!grants.includes("authorization_code")) {
      throw new OAuthError("invalid_client_metadata", "grant_types must include authorization_code.");
    }
    if (Array.isArray(body.response_types) && !body.response_types.includes("code")) {
      throw new OAuthError("invalid_client_metadata", "response_types must include code.");
    }
    if (data.clients.length >= 5000) {
      const used = new Set(data.grants.map((g) => g.clientId));
      data.clients = data.clients.filter((c) => used.has(c.id) || c.createdAt > Date.now() - 86400_000);
      if (data.clients.length >= 5000) throw new OAuthError("temporarily_unavailable", "Too many clients.", 503);
    }
    const clientSecret = authMethod === "none" ? null : secret("cs_");
    const client = {
      id: id("client"),
      name: str(body.client_name).slice(0, 80) || "Unnamed agent",
      redirectUris: uris,
      authMethod,
      secretHash: clientSecret ? sha256(clientSecret) : null,
      createdAt: Date.now(),
    };
    data.clients.push(client);
    save();
    return {
      client_id: client.id,
      client_id_issued_at: Math.floor(client.createdAt / 1000),
      ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
      client_name: client.name,
      redirect_uris: uris,
      token_endpoint_auth_method: authMethod,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    };
  }

  function redirectBack(redirectUri, params) {
    const url = new URL(redirectUri);
    for (const [key, value] of Object.entries({ ...params, iss: config.issuer })) {
      if (value) url.searchParams.set(key, value);
    }
    return url.toString();
  }

  function resolveResource(client, resource) {
    const expected = client.firstParty ? config.apiResource : config.mcpResource;
    if (!resource) return expected;
    const value = str(resource).replace(/\/$/, "");
    if (value === expected || (!client.firstParty && value === config.issuer)) return expected;
    throw new OAuthError("invalid_target", `Unknown resource. Use ${expected}.`);
  }

  // Returns { request } or { redirect }. Throws when the redirect target cannot be trusted.
  function startAuthorization(query) {
    const client = findClient(str(query.client_id));
    if (!client) throw new OAuthError("invalid_client", "This application is not registered.");
    const redirectUri = str(query.redirect_uri);
    if (!redirectUri || !redirectMatches(client.redirectUris, redirectUri)) {
      throw new OAuthError("invalid_request", "The redirect URI does not match the registered one.");
    }
    const state = str(query.state).slice(0, 2000);
    try {
      if (query.response_type !== "code") {
        throw new OAuthError("unsupported_response_type", "Only response_type=code is supported.");
      }
      const challenge = str(query.code_challenge);
      if (query.code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
        throw new OAuthError("invalid_request", "PKCE with code_challenge_method=S256 is required.");
      }
      const allowed = client.firstParty ? WEB_SCOPES : Object.keys(AGENT_SCOPES);
      // Refresh tokens are always issued, so offline_access is accepted and ignored.
      let scopes = parseScopes(query.scope).filter((s) => s !== "offline_access");
      const unknown = scopes.filter((s) => !allowed.includes(s));
      if (unknown.length) throw new OAuthError("invalid_scope", `Unsupported scope: ${unknown.join(" ")}`);
      if (!scopes.length) scopes = client.firstParty ? WEB_SCOPES : DEFAULT_SCOPES;
      const resource = resolveResource(client, query.resource);

      const request = {
        id: secret("req_"),
        csrf: secret(),
        clientId: client.id,
        redirectUri,
        state,
        challenge,
        scopes,
        resource,
        mode: query.screen === "signup" ? "signup" : "login",
        expiresAt: Date.now() + REQUEST_TTL,
      };
      data.requests.push(request);
      save();
      return { request };
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;
      return { redirect: redirectBack(redirectUri, { error: error.error, error_description: error.message, state }) };
    }
  }

  const findRequest = (requestId) => data.requests.find((r) => r.id === requestId && r.expiresAt > Date.now());

  function dropRequest(request) {
    data.requests = data.requests.filter((r) => r.id !== request.id);
  }

  function deny(request) {
    dropRequest(request);
    save();
    return redirectBack(request.redirectUri, {
      error: "access_denied",
      error_description: "The user denied the request.",
      state: request.state,
    });
  }

  function approve(request, userId, scopes) {
    const granted = request.scopes.filter((s) => scopes.includes(s));
    if (!granted.length) throw new OAuthError("invalid_scope", "Select at least one permission.");
    const code = secret("code_");
    data.codes.push({
      hash: sha256(code),
      clientId: request.clientId,
      userId,
      redirectUri: request.redirectUri,
      challenge: request.challenge,
      scopes: granted,
      resource: request.resource,
      grantId: null,
      expiresAt: Date.now() + CODE_TTL,
    });
    dropRequest(request);
    save();
    return redirectBack(request.redirectUri, { code, state: request.state });
  }

  function authenticateClient(body, authHeader) {
    let clientId = str(body.client_id);
    let clientSecret = str(body.client_secret);
    let method = clientSecret ? "client_secret_post" : "none";
    if (authHeader?.startsWith("Basic ")) {
      const decoded = Buffer.from(authHeader.slice(6), "base64").toString();
      const split = decoded.indexOf(":");
      try {
        clientId = decodeURIComponent(decoded.slice(0, split).replace(/\+/g, " "));
        clientSecret = decodeURIComponent(decoded.slice(split + 1).replace(/\+/g, " "));
      } catch {
        throw new OAuthError("invalid_client", "Malformed client credentials.", 401);
      }
      method = "client_secret_basic";
    }
    const client = findClient(clientId);
    if (!client) throw new OAuthError("invalid_client", "Unknown client.", 401);
    if (client.authMethod !== "none") {
      if (method === "none" || !safeEqual(sha256(clientSecret), client.secretHash)) {
        throw new OAuthError("invalid_client", "Client authentication failed.", 401);
      }
    }
    return client;
  }

  function revokeGrant(grantId) {
    data.grants = data.grants.filter((g) => g.id !== grantId);
    data.tokens = data.tokens.filter((t) => t.grantId !== grantId);
    save();
  }

  function issueTokens(grant, scopes) {
    const access = secret("at_");
    const refresh = secret("rt_");
    const now = Date.now();
    data.tokens.push(
      { hash: sha256(access), type: "access", grantId: grant.id, scopes, expiresAt: now + config.accessTtl * 1000 },
      { hash: sha256(refresh), type: "refresh", grantId: grant.id, used: false, expiresAt: grant.expiresAt }
    );
    grant.lastUsedAt = nowIso();
    save();
    return {
      access_token: access,
      token_type: "Bearer",
      expires_in: config.accessTtl,
      refresh_token: refresh,
      scope: scopes.join(" "),
    };
  }

  function exchange(body, authHeader) {
    const client = authenticateClient(body, authHeader);

    if (body.grant_type === "authorization_code") {
      const code = data.codes.find((c) => c.hash === sha256(str(body.code)) && c.expiresAt > Date.now());
      if (!code || code.clientId !== client.id) throw new OAuthError("invalid_grant", "Invalid or expired code.");
      if (code.grantId) {
        revokeGrant(code.grantId);
        throw new OAuthError("invalid_grant", "This code was already used.");
      }
      if (body.redirect_uri !== undefined && str(body.redirect_uri) !== code.redirectUri) throw new OAuthError("invalid_grant", "redirect_uri mismatch.");
      const verifier = str(body.code_verifier);
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !safeEqual(sha256(verifier), code.challenge)) {
        throw new OAuthError("invalid_grant", "PKCE verification failed.");
      }
      if (body.resource && resolveResource(client, body.resource) !== code.resource) {
        throw new OAuthError("invalid_target", "resource mismatch.");
      }
      const grant = {
        id: id("grant"),
        clientId: client.id,
        clientName: client.name,
        firstParty: Boolean(client.firstParty),
        userId: code.userId,
        scopes: code.scopes,
        resource: code.resource,
        createdAt: nowIso(),
        expiresAt: Date.now() + config.refreshTtl * 1000,
      };
      code.grantId = grant.id;
      data.grants.push(grant);
      return issueTokens(grant, grant.scopes);
    }

    if (body.grant_type === "refresh_token") {
      const token = findToken(str(body.refresh_token), "refresh");
      const grant = token && data.grants.find((g) => g.id === token.grantId);
      if (!grant || grant.clientId !== client.id) throw new OAuthError("invalid_grant", "Invalid refresh token.");
      if (token.used) {
        revokeGrant(grant.id);
        throw new OAuthError("invalid_grant", "Refresh token reuse detected. Access was revoked.");
      }
      if (body.resource) resolveResource(client, body.resource);
      const scopes = body.scope ? parseScopes(body.scope).filter((s) => s !== "offline_access") : grant.scopes;
      if (!scopes.length || scopes.some((s) => !grant.scopes.includes(s))) {
        throw new OAuthError("invalid_scope", "A refresh cannot add scopes.");
      }
      token.used = true;
      return issueTokens(grant, scopes);
    }

    throw new OAuthError("unsupported_grant_type", "Use authorization_code or refresh_token.");
  }

  function findToken(value, type) {
    if (!value) return null;
    const hash = sha256(value);
    return data.tokens.find((t) => t.hash === hash && (!type || t.type === type) && t.expiresAt > Date.now());
  }

  function revoke(body, authHeader) {
    const client = authenticateClient(body, authHeader);
    const token = findToken(str(body.token));
    const grant = token && data.grants.find((g) => g.id === token.grantId);
    if (grant && grant.clientId === client.id) revokeGrant(grant.id);
  }

  function verify(value, resource) {
    const token = findToken(value, "access");
    if (!token) return null;
    const grant = data.grants.find((g) => g.id === token.grantId && g.expiresAt > Date.now());
    if (!grant || grant.resource !== resource) return null;
    const user = data.users.find((u) => u.id === grant.userId);
    return user ? { user, grant, scopes: token.scopes } : null;
  }

  function listGrants(userId) {
    return data.grants
      .filter((g) => g.userId === userId && !g.firstParty && g.expiresAt > Date.now())
      .map((g) => ({
        id: g.id,
        clientId: g.clientId,
        clientName: g.clientName,
        scopes: g.scopes,
        createdAt: g.createdAt,
        lastUsedAt: g.lastUsedAt,
        expiresAt: new Date(g.expiresAt).toISOString(),
      }))
      .reverse();
  }

  function revokeUserGrant(userId, grantId) {
    const grant = data.grants.find((g) => g.id === grantId && g.userId === userId);
    if (!grant) return false;
    revokeGrant(grant.id);
    return true;
  }

  return {
    metadata, resourceMetadata, register, findClient, startAuthorization, findRequest,
    approve, deny, exchange, revoke, verify, listGrants, revokeUserGrant,
  };
}
