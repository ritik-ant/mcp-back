import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";

const COLLECTIONS = ["users", "sessions", "clients", "requests", "codes", "grants", "tokens", "products", "orders"];

const SAMPLES = [
  ["Pour-over coffee kettle", "Gooseneck steel kettle with a 1 litre capacity and a wooden handle.", "Kitchen", 2499, 12, ["coffee", "kettle"]],
  ["Noise-cancelling headphones", "Over-ear wireless headphones with 40 hours of battery life.", "Electronics", 7999, 8, ["audio", "wireless"]],
  ["Mechanical keyboard", "Compact 75% keyboard with hot-swappable tactile switches.", "Electronics", 5499, 15, ["keyboard", "desk"]],
  ["Canvas backpack", "Water-resistant 20 litre backpack with a padded laptop sleeve.", "Travel", 3299, 20, ["bag", "laptop"]],
  ["Ceramic desk lamp", "Dimmable warm-light lamp with a handmade ceramic base.", "Home", 1899, 6, ["lamp", "desk"]],
];

export function openStore(config) {
  const file = config.dataFile;
  const data = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  for (const key of COLLECTIONS) data[key] ||= [];

  function save() {
    const now = Date.now();
    for (const key of ["sessions", "requests", "codes", "tokens"]) {
      data[key] = data[key].filter((item) => item.expiresAt > now);
    }
    data.grants = data.grants.filter((grant) => grant.expiresAt > now);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  if (!data.initialized) {
    data.initialized = true;
    if (config.seedProducts) {
      const scale = config.payments.currency === "INR" ? 100 : 1;
      for (const [name, description, category, price, stock, tags] of SAMPLES) {
        const now = new Date().toISOString();
        data.products.push({
          id: `prd_${randomUUID()}`,
          ownerId: null,
          name,
          description,
          category,
          priceMinor: price * scale,
          currency: config.payments.currency,
          stock,
          tags,
          imageUrl: "",
          createdAt: now,
          updatedAt: now,
        });
      }
    }
    save();
  }

  return { data, save };
}
