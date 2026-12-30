import { randomBytes } from "node:crypto";
import { ApiError, id, nowIso, str } from "./util.js";

const MAX_PRICE = 500000;

function text(value, label, min, max) {
  const v = str(value);
  if (v.length < min || v.length > max) throw new ApiError(400, `${label} must be ${min} to ${max} characters.`);
  return v;
}

function number(value, label) {
  const n = typeof value === "string" && value.trim() !== "" ? Number(value) : value;
  if (typeof n !== "number" || !Number.isFinite(n)) throw new ApiError(400, `${label} must be a number.`);
  return n;
}

function integer(value, label, min, max) {
  const n = number(value, label);
  if (!Number.isInteger(n) || n < min || n > max) throw new ApiError(400, `${label} must be a whole number from ${min} to ${max}.`);
  return n;
}

const has = (v) => v !== undefined && v !== null && v !== "";
const money = (minor) => minor / 100;

function fields(input, partial) {
  const out = {};
  const want = (k) => !partial || input[k] !== undefined;
  if (want("name")) out.name = text(input.name, "Name", 2, 120);
  if (want("description")) out.description = text(input.description, "Description", 0, 2000);
  if (want("category")) out.category = text(input.category || "General", "Category", 1, 60);
  if (want("price")) {
    const price = number(input.price, "Price");
    if (price < 1 || price > MAX_PRICE) throw new ApiError(400, `Price must be between 1 and ${MAX_PRICE}.`);
    out.priceMinor = Math.round(price * 100);
  }
  if (want("stock")) out.stock = integer(has(input.stock) ? input.stock : 1, "Stock", 0, 100000);
  if (want("tags")) {
    const tags = typeof input.tags === "string" ? input.tags.split(",") : input.tags ?? [];
    if (!Array.isArray(tags)) throw new ApiError(400, "Tags must be a list.");
    out.tags = [...new Set(tags.map((t) => str(t).toLowerCase().slice(0, 30)).filter(Boolean))].slice(0, 10);
  }
  if (want("imageUrl")) {
    const url = str(input.imageUrl);
    if (url && (!/^https:\/\/[^\s"'<>]+$/.test(url) || url.length > 1000)) {
      throw new ApiError(400, "Image URL must start with https://.");
    }
    out.imageUrl = url;
  }
  return out;
}

export function createShop(config, store, payments) {
  const { data, save } = store;
  const active = () => data.products.filter((p) => !p.deletedAt);

  function view(p, userId) {
    const owner = p.ownerId && data.users.find((u) => u.id === p.ownerId);
    return {
      id: p.id,
      name: p.name,
      description: p.description,
      category: p.category,
      price: money(p.priceMinor),
      currency: p.currency,
      stock: p.stock,
      inStock: p.stock > 0,
      tags: p.tags,
      imageUrl: p.imageUrl,
      seller: owner ? owner.name : "Northline Market",
      mine: Boolean(userId && p.ownerId === userId),
      url: `${config.appUrl}/products/${p.id}`,
      createdAt: p.createdAt,
    };
  }

  function find(productId) {
    const p = active().find((item) => item.id === productId);
    if (!p) throw new ApiError(404, "Product not found.", "not_found");
    return p;
  }

  function owned(userId, productId) {
    const p = find(productId);
    if (p.ownerId !== userId) throw new ApiError(403, "You can only change products you listed.", "forbidden");
    return p;
  }

  function score(p, terms) {
    const name = p.name.toLowerCase();
    const tags = p.tags.join(" ");
    const category = p.category.toLowerCase();
    const description = p.description.toLowerCase();
    let total = 0;
    for (const term of terms) {
      const s = (name.includes(term) ? 5 : 0) + (tags.includes(term) ? 3 : 0) +
        (category.includes(term) ? 2 : 0) + (description.includes(term) ? 1 : 0);
      if (!s) return 0;
      total += s;
    }
    return total;
  }

  function search(input = {}, userId) {
    const terms = str(input.query).toLowerCase().slice(0, 200).split(/\s+/).filter(Boolean);
    const category = str(input.category).toLowerCase();
    const min = has(input.minPrice) ? number(input.minPrice, "minPrice") * 100 : -Infinity;
    const max = has(input.maxPrice) ? number(input.maxPrice, "maxPrice") * 100 : Infinity;
    const inStock = input.inStock === true || input.inStock === "true";
    const mine = input.mine === true || input.mine === "true";
    const limit = has(input.limit) ? integer(input.limit, "limit", 1, 50) : 20;
    const offset = has(input.offset) ? integer(input.offset, "offset", 0, 100000) : 0;

    const matches = active()
      .filter((p) => (!category || p.category.toLowerCase() === category) && p.priceMinor >= min &&
        p.priceMinor <= max && (!inStock || p.stock > 0) && (!mine || (userId && p.ownerId === userId)))
      .map((p) => ({ p, s: terms.length ? score(p, terms) : 1 }))
      .filter((m) => m.s > 0);

    const newest = (a, b) => b.p.createdAt.localeCompare(a.p.createdAt);
    const sorts = {
      relevance: (a, b) => b.s - a.s || newest(a, b),
      newest,
      price_asc: (a, b) => a.p.priceMinor - b.p.priceMinor,
      price_desc: (a, b) => b.p.priceMinor - a.p.priceMinor,
    };
    matches.sort(Object.hasOwn(sorts, input.sort) ? sorts[input.sort] : sorts.relevance);

    return {
      products: matches.slice(offset, offset + limit).map((m) => view(m.p, userId)),
      total: matches.length,
      limit,
      offset,
      categories: [...new Set(active().map((p) => p.category))].sort(),
    };
  }

  function add(userId, input = {}) {
    const now = nowIso();
    const p = { id: id("prd"), ownerId: userId, ...fields(input, false), currency: payments.info.currency, createdAt: now, updatedAt: now };
    data.products.push(p);
    save();
    return { product: view(p, userId) };
  }

  function update(userId, productId, input = {}) {
    const p = owned(userId, productId);
    Object.assign(p, fields(input, true), { updatedAt: nowIso() });
    save();
    return { product: view(p, userId) };
  }

  function remove(userId, productId) {
    owned(userId, productId).deletedAt = nowIso();
    save();
    return { deleted: true };
  }

  function orderView(o) {
    return {
      id: o.id,
      productId: o.productId,
      productName: o.productName,
      quantity: o.quantity,
      amount: money(o.amountMinor),
      currency: o.currency,
      status: o.status,
      provider: o.provider,
      checkoutUrl: o.status === "pending" ? o.checkoutUrl : null,
      paymentId: o.paymentId || null,
      createdBy: o.createdBy,
      createdAt: o.createdAt,
      paidAt: o.paidAt || null,
    };
  }

  async function checkout(auth, input = {}) {
    if (!payments.gateway) {
      throw new ApiError(503, "Payments are not set up. Add Razorpay or Stripe keys to the backend.", "payments_disabled");
    }
    const p = find(str(input.productId));
    const quantity = has(input.quantity) ? integer(input.quantity, "Quantity", 1, 100) : 1;
    if (p.stock < quantity) {
      throw new ApiError(409, p.stock ? `Only ${p.stock} left in stock.` : "This product is out of stock.", "out_of_stock");
    }
    const pending = data.orders.filter((o) => o.userId === auth.user.id && o.status === "pending" &&
      Date.parse(o.createdAt) > Date.now() - 3600_000);
    if (pending.length >= 10) throw new ApiError(429, "Too many unpaid checkouts. Finish one or wait an hour.", "rate_limited");

    const order = {
      id: `ord_${randomBytes(16).toString("hex")}`,
      userId: auth.user.id,
      productId: p.id,
      productName: p.name,
      quantity,
      unitPriceMinor: p.priceMinor,
      amountMinor: p.priceMinor * quantity,
      currency: p.currency,
      status: "pending",
      provider: payments.info.provider,
      createdBy: auth.grant.firstParty ? "website" : auth.grant.clientName,
      createdAt: nowIso(),
    };
    const { ref, url } = await payments.gateway.create(order, auth.user, `${config.appUrl}/orders/${order.id}`);
    Object.assign(order, { providerRef: ref, checkoutUrl: url });
    data.orders.push(order);
    save();
    return { order: orderView(order) };
  }

  // The only path to "paid". Input comes from the provider API or a signed webhook.
  function settle(result) {
    if (!result) return;
    const order = data.orders.find((o) => o.providerRef === result.ref && o.provider === payments.info.provider);
    if (!order || order.status === "paid" || result.status === "pending" || result.status === order.status) return;
    if (result.status === "paid") {
      if (result.amountMinor !== order.amountMinor || result.currency !== order.currency) {
        console.error(`Payment mismatch on ${order.id}`);
        order.status = "review";
        save();
        return;
      }
      order.paidAt = nowIso();
      order.paymentId = result.paymentId;
      const p = data.products.find((item) => item.id === order.productId);
      if (p) p.stock = Math.max(0, p.stock - order.quantity);
    }
    order.status = result.status;
    save();
  }

  async function getOrder(userId, orderId) {
    const order = data.orders.find((o) => o.id === orderId && o.userId === userId);
    if (!order) throw new ApiError(404, "Order not found.", "not_found");
    if (order.status === "pending" && payments.gateway && order.provider === payments.info.provider) {
      try {
        settle(await payments.gateway.fetch(order.providerRef));
      } catch (error) {
        if (!(error instanceof ApiError)) throw error;
      }
    }
    return { order: orderView(order) };
  }

  function listOrders(userId) {
    return { orders: data.orders.filter((o) => o.userId === userId).reverse().slice(0, 100).map(orderView) };
  }

  function webhook(provider, raw, headers) {
    if (!payments.gateway || provider !== payments.info.provider) throw new ApiError(404, "Unknown webhook.");
    settle(payments.gateway.webhook(Buffer.isBuffer(raw) ? raw : Buffer.alloc(0), headers));
    return { received: true };
  }

  return {
    search, add, update, remove, checkout, getOrder, listOrders, webhook,
    get: (productId, userId) => ({ product: view(find(productId), userId) }),
  };
}
