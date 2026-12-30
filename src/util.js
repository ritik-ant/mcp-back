import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

export class ApiError extends Error {
  constructor(status, message, code = "invalid_request") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const id = (prefix) => `${prefix}_${randomUUID()}`;
export const secret = (prefix = "") => `${prefix}${randomBytes(32).toString("base64url")}`;
export const sha256 = (value) => createHash("sha256").update(String(value)).digest("base64url");
export const nowIso = () => new Date().toISOString();

export function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
}

export function str(value) {
  return typeof value === "string" ? value.trim() : "";
}

export function rateLimiter(limit, windowMs) {
  const hits = new Map();
  return (key) => {
    const now = Date.now();
    if (hits.size > 10000) {
      for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
    }
    let entry = hits.get(key);
    if (!entry || entry.reset <= now) {
      entry = { count: 0, reset: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    return entry.count <= limit;
  };
}

export function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
