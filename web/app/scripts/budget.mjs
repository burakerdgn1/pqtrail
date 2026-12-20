import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dist = join(fileURLToPath(new URL(".", import.meta.url)), "..", "dist", "assets");
const ceiling = Number(process.env.PQTRAIL_BUDGET_BYTES ?? "700000");

let total = 0;
for (const name of readdirSync(dist)) {
  if (!name.endsWith(".js") && !name.endsWith(".css")) continue;
  if (name.endsWith(".wasm")) continue;
  total += statSync(join(dist, name)).size;
}

console.log("js+css bytes", total, "ceiling", ceiling);
if (total > ceiling) {
  console.error("performance budget exceeded");
  process.exit(1);
}
