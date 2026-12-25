import { cpSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const here = dirname(fileURLToPath(import.meta.url));
const proto = join(here, "..");
const root = join(proto, "../..");
const pub = join(proto, "public");
const demo = join(root, "demo/wasm-verify");

mkdirSync(join(pub, "demo"), { recursive: true });
mkdirSync(join(pub, "wasm"), { recursive: true });

const wasm = spawnSync(
  "make",
  ["-C", demo],
  { stdio: "inherit", env: { ...process.env, GOTOOLCHAIN: "local", GOFLAGS: "-mod=readonly" } },
);
if (wasm.status !== 0) {
  process.exit(wasm.status ?? 1);
}

for (const name of [
  "f4-package.json",
  "f4-ed25519.pub",
  "f4-mldsa65.pub",
  "f4-checkpoint.vkey",
  "f4-witness.vkey",
  "f4-trust-root",
  "corrupt-signature.json",
  "ed25519.pub",
  "mldsa65.pub",
  "checkpoint.vkey",
  "witness.vkey",
  "trust-root",
]) {
  cpSync(join(demo, name), join(pub, "demo", name));
}
cpSync(join(demo, "pqtrail.wasm"), join(pub, "wasm", "pqtrail.wasm"));
cpSync(join(demo, "wasm_exec.js"), join(pub, "wasm", "wasm_exec.js"));
cpSync(join(demo, "restart.js"), join(pub, "wasm", "restart.js"));

if (!existsSync(join(pub, "wasm", "pqtrail.wasm"))) {
  throw new Error("pqtrail.wasm missing after make");
}
