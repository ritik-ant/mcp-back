import { createHmac } from "node:crypto";
import { ApiError, safeEqual } from "./util.js";

const hmac = (key, payload) => createHmac("sha256", key).update(payload).digest("hex");
const CHECKOUT_TTL_SECONDS = 3600;

async function call(fetchImpl, url, options, provider) {
  let response;
  try {
    response = await fetchImpl(url, { ...options, signal: AbortSignal.timeout(15000) });
  } catch {
    throw new ApiError(502, `Could not reach ${provider}. Try again.`, "payment_unavailable");
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = body.error?.description || body.error?.message || `HTTP ${response.status}`;
    console.error(`${provider} error: ${detail}`);
    throw new ApiError(502, `${provider} rejected the request: ${detail}`, "payment_error");
  }
  return body;
}

function razorpay(keys, fetchImpl) {
  const headers = {
    Authorization: `Basic ${Buffer.from(`${keys.keyId}:${keys.keySecret}`).toString("base64")}`,
    "Content-Type": "application/json",
  };
  const base = "https://api.razorpay.com/v1/payment_links";
  const read = (link) => ({
    ref: link.id,
    orderId: link.reference_id,
    status: link.status === "paid" ? "paid" : ["expired", "cancelled"].includes(link.status) ? link.status : "pending",
    amountMinor: link.status === "paid" ? link.amount_paid : link.amount,
    currency: String(link.currency || "").toUpperCase(),
    paymentId: link.payments?.[0]?.payment_id || null,
  });
  return {
    async create(order, user, returnUrl) {
      const link = await call(fetchImpl, base, {
        method: "POST",
        headers,
        body: JSON.stringify({
          amount: order.amountMinor,
          currency: order.currency,
          accept_partial: false,
          reference_id: order.id.slice(0, 40),
          description: `${order.quantity} x ${order.productName}`.slice(0, 250),
          customer: { name: user.name, email: user.email },
          notify: { sms: false, email: false },
          reminder_enable: false,
          expire_by: Math.floor(Date.now() / 1000) + CHECKOUT_TTL_SECONDS,
          callback_url: returnUrl,
          callback_method: "get",
        }),
      }, "Razorpay");
      return { ref: link.id, url: link.short_url };
    },
    async fetch(ref) {
      return read(await call(fetchImpl, `${base}/${encodeURIComponent(ref)}`, { headers }, "Razorpay"));
    },
    webhook(raw, reqHeaders) {
      if (!keys.webhookSecret) throw new ApiError(503, "Webhook secret is not configured.");
      if (!safeEqual(hmac(keys.webhookSecret, raw), reqHeaders["x-razorpay-signature"] || "")) {
        throw new ApiError(400, "Invalid webhook signature.");
      }
      const event = JSON.parse(raw.toString());
      const link = event.payload?.payment_link?.entity;
      if (!event.event?.startsWith("payment_link.") || !link) return null;
      const result = read(link);
      result.paymentId ||= event.payload?.payment?.entity?.id || null;
      return result;
    },
  };
}

function stripe(keys, fetchImpl) {
  const headers = { Authorization: `Bearer ${keys.secretKey}` };
  const base = "https://api.stripe.com/v1/checkout/sessions";
  const read = (s) => ({
    ref: s.id,
    orderId: s.client_reference_id,
    status: s.payment_status === "paid" ? "paid" : s.status === "expired" ? "expired" : "pending",
    amountMinor: s.amount_total,
    currency: String(s.currency || "").toUpperCase(),
    paymentId: s.payment_intent || null,
  });
  return {
    async create(order, user, returnUrl) {
      const form = new URLSearchParams({
        mode: "payment",
        client_reference_id: order.id,
        customer_email: user.email,
        success_url: returnUrl,
        cancel_url: `${returnUrl}?cancelled=1`,
        expires_at: String(Math.floor(Date.now() / 1000) + CHECKOUT_TTL_SECONDS),
        "line_items[0][quantity]": String(order.quantity),
        "line_items[0][price_data][currency]": order.currency.toLowerCase(),
        "line_items[0][price_data][unit_amount]": String(order.unitPriceMinor),
        "line_items[0][price_data][product_data][name]": order.productName,
        "metadata[order_id]": order.id,
      });
      const session = await call(fetchImpl, base, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/x-www-form-urlencoded", "Idempotency-Key": order.id },
        body: form.toString(),
      }, "Stripe");
      return { ref: session.id, url: session.url };
    },
    async fetch(ref) {
      return read(await call(fetchImpl, `${base}/${encodeURIComponent(ref)}`, { headers }, "Stripe"));
    },
    webhook(raw, reqHeaders) {
      if (!keys.webhookSecret) throw new ApiError(503, "Webhook secret is not configured.");
      const parts = String(reqHeaders["stripe-signature"] || "").split(",").map((p) => p.trim().split("="));
      const t = parts.find(([k]) => k === "t")?.[1];
      const expected = hmac(keys.webhookSecret, `${t}.${raw.toString()}`);
      const fresh = t && Math.abs(Date.now() / 1000 - Number(t)) <= 300;
      if (!fresh || !parts.some(([k, v]) => k === "v1" && safeEqual(expected, v))) {
        throw new ApiError(400, "Invalid webhook signature.");
      }
      const event = JSON.parse(raw.toString());
      if (!event.type?.startsWith("checkout.session.")) return null;
      return read(event.data.object);
    },
  };
}

export function createPayments(config, fetchImpl = fetch) {
  const { provider, currency, live } = config.payments;
  const gateway = provider ? { razorpay, stripe }[provider](config.payments[provider], fetchImpl) : null;
  return {
    info: { enabled: Boolean(gateway), provider: provider || null, currency, mode: gateway ? (live ? "live" : "test") : "disabled" },
    gateway,
  };
}
