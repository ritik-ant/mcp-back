import fs from "node:fs";
import path from "node:path";

function storePath() {
  return path.resolve(process.env.DATA_FILE || path.join(process.cwd(), "data", "store.json"));
}

function emptyStore() {
  return { users: [], appointments: [] };
}

export function load() {
  const file = storePath();
  if (!fs.existsSync(file)) return emptyStore();
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  return {
    users: Array.isArray(parsed.users) ? parsed.users : [],
    appointments: Array.isArray(parsed.appointments) ? parsed.appointments : [],
  };
}

function save(data) {
  const file = storePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`);
}

let chain = Promise.resolve();

export function update(mutator) {
  const run = chain.then(async () => {
    const data = load();
    const result = await mutator(data);
    save(data);
    return result;
  });
  chain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}
