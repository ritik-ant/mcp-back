import fs from "node:fs";
import path from "node:path";

export function loadEnvFile(file = path.resolve(".env")) {
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || process.env[match[1]] !== undefined) continue;
    process.env[match[1]] = match[2].replace(/^(["'])(.*)\1$/, "$2");
  }
}

const trim = (value) => String(value || "").trim().replace(/\/+$/, "");

export function readConfig(env = process.env) {
  const production = env.NODE_ENV === "production";
  const port = Number(env.PORT || 4000);
  const issuer = trim(env.ISSUER_URL || env.RENDER_EXTERNAL_URL || `http://localhost:${port}`);
  const appUrl = trim(env.APP_URL || "http://localhost:3000");

  if (production) {
    if (!issuer.startsWith("https://")) throw new Error("ISSUER_URL must be an https URL in production.");
    if (!env.APP_URL || !appUrl.startsWith("https://")) throw new Error("APP_URL must be an https URL in production.");
  }

  const razorpay = {
    keyId: env.RAZORPAY_KEY_ID || "",
    keySecret: env.RAZORPAY_KEY_SECRET || "",
    webhookSecret: env.RAZORPAY_WEBHOOK_SECRET || "",
  };
  const stripe = {
    secretKey: env.STRIPE_SECRET_KEY || "",
    webhookSecret: env.STRIPE_WEBHOOK_SECRET || "",
  };

  let provider = (env.PAYMENT_PROVIDER || "").toLowerCase();
  if (!provider) {
    if (razorpay.keyId && razorpay.keySecret) provider = "razorpay";
    else if (stripe.secretKey) provider = "stripe";
  }
  if (provider && !["razorpay", "stripe"].includes(provider)) {
    throw new Error("PAYMENT_PROVIDER must be razorpay or stripe.");
  }
  if (provider === "razorpay" && !(razorpay.keyId && razorpay.keySecret)) {
    throw new Error("RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET are required.");
  }
  if (provider === "stripe" && !stripe.secretKey) throw new Error("STRIPE_SECRET_KEY is required.");

  const currency = (env.CURRENCY || (provider === "stripe" ? "USD" : "INR")).toUpperCase();
  if (!["INR", "USD", "EUR", "GBP", "AUD", "CAD", "SGD", "AED"].includes(currency)) {
    throw new Error("CURRENCY must be one of INR, USD, EUR, GBP, AUD, CAD, SGD, AED.");
  }

  const live =
    provider === "razorpay"
      ? razorpay.keyId.startsWith("rzp_live_")
      : provider === "stripe" && /^(sk|rk)_live_/.test(stripe.secretKey);

  return {
    production,
    port,
    issuer,
    appUrl,
    mcpResource: `${issuer}/mcp`,
    apiResource: `${issuer}/api`,
    secureCookies: issuer.startsWith("https://"),
    corsOrigins: [appUrl, ...(env.CORS_ORIGIN || "").split(",").map(trim).filter(Boolean)],
    dataFile: path.resolve(env.DATA_FILE || path.join("data", "shop.json")),
    seedProducts: env.SEED_PRODUCTS ? env.SEED_PRODUCTS === "true" : !live,
    accessTtl: Number(env.ACCESS_TOKEN_TTL || 900),
    refreshTtl: Number(env.REFRESH_TOKEN_TTL || 30 * 24 * 3600),
    bcryptRounds: Number(env.BCRYPT_ROUNDS || 11),
    payments: { provider, currency, live, razorpay, stripe },
  };
}
