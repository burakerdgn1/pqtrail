import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import AxeBuilder from "@axe-core/playwright";

const here = dirname(fileURLToPath(import.meta.url));
const app = join(here, "..");
const root = join(app, "../..");
const image = "postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49";
const pgName = "pqtrail-f5-e2e";
const pgPort = "55432";
const adminDSN = `postgres://postgres:pqtrail-test@127.0.0.1:${pgPort}/pqtrail?sslmode=disable`;
const appDSN = `postgres://pqtrail_app:pqtrail-test@127.0.0.1:${pgPort}/pqtrail?sslmode=disable`;
const issuer = "http://127.0.0.1:8081";
const ui = "http://127.0.0.1:5175";

const children = [];

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: "utf8", ...opts });
  if (res.status !== 0) {
    throw new Error((res.stderr || res.stdout || cmd + " failed").trim());
  }
  return res.stdout;
}

function start(cmd, args, opts = {}) {
  const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], ...opts });
  children.push(child);
  return child;
}

function waitFor(child, needle, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buf = "";
    const timer = setTimeout(() => reject(new Error("timeout waiting for " + needle + " in " + buf)), timeoutMs);
    const onData = (chunk) => {
      buf += chunk.toString();
      if (buf.includes(needle)) {
        clearTimeout(timer);
        child.stdout.off("data", onData);
        child.stderr.off("data", onData);
        resolve(buf);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(cmdExit(child) + " exited " + code + " " + buf));
    });
  });
}

function cmdExit(child) {
  return child.spawnargs?.join(" ") ?? "process";
}

async function waitHTTP(url, timeoutMs) {
  const startAt = Date.now();
  while (Date.now() - startAt < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok || res.status === 401) return;
    } catch {
      /* retry */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("timeout " + url);
}

function stopAll() {
  for (const child of children) {
    child.kill("SIGTERM");
  }
  spawnSync("docker", ["rm", "-f", pgName], { stdio: "ignore" });
}

async function pkceToken() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const redirect = ui + "/";
  const auth =
    issuer +
    "/authorize?" +
    new URLSearchParams({
      response_type: "code",
      client_id: "pqtrail-ui",
      redirect_uri: redirect,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "seed",
      login: "ada",
    });
  const res = await fetch(auth, { redirect: "manual" });
  const loc = res.headers.get("location");
  if (!loc) throw new Error("authorize did not redirect");
  const code = new URL(loc).searchParams.get("code");
  const tokenRes = await fetch(issuer + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: "pqtrail-ui",
      code,
      redirect_uri: redirect,
      code_verifier: verifier,
    }),
  });
  if (!tokenRes.ok) throw new Error("token " + tokenRes.status);
  const body = await tokenRes.json();
  return body.access_token;
}

async function seed() {
  run("docker", [
    "run",
    "-d",
    "--name",
    pgName,
    "-e",
    "POSTGRES_PASSWORD=pqtrail-test",
    "-e",
    "POSTGRES_DB=pqtrail",
    "-p",
    "127.0.0.1:" + pgPort + ":5432",
    image,
  ]);
  for (let i = 0; i < 40; i++) {
    const ready = spawnSync("docker", ["exec", pgName, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"], {
      encoding: "utf8",
    });
    if (ready.status === 0) break;
    await new Promise((r) => setTimeout(r, 500));
    if (i === 39) throw new Error("postgres not ready");
  }
  let migrated = false;
  for (let i = 0; i < 20; i++) {
    const migrate = spawnSync(join(root, "bin/pqtrail"), ["server", "migrate", "--database-url", adminDSN], {
      encoding: "utf8",
    });
    if (migrate.status === 0) {
      migrated = true;
      break;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  if (!migrated) {
    throw new Error("postgres migrate failed after TCP ready");
  }
  run("docker", [
    "exec",
    pgName,
    "psql",
    "-U",
    "postgres",
    "-d",
    "pqtrail",
    "-c",
    "ALTER ROLE pqtrail_app WITH LOGIN PASSWORD 'pqtrail-test'",
  ]);
  const idp = start(join(root, "bin/pqtrail"), ["server", "idp", "--listen", "127.0.0.1:8081"]);
  await waitFor(idp, "idp listening", 15000);
  const demo = join(root, "demo/wasm-verify");
  const trustRoot = readFileSync(join(demo, "f4-trust-root"), "utf8").trim();
  const serve = start(join(root, "bin/pqtrail"), [
    "server",
    "serve",
    "--listen",
    "127.0.0.1:8080",
    "--issuer",
    issuer,
    "--audience",
    "pqtrail",
    "--database-url",
    appDSN,
    "--ed25519",
    join(demo, "f4-ed25519.pub"),
    "--mldsa65",
    join(demo, "f4-mldsa65.pub"),
    "--checkpoint",
    join(demo, "f4-checkpoint.vkey"),
    "--trust-root",
    trustRoot,
    "--witness",
    join(root, "demo/f4-uctan-uca-2026-12-18/witness.vkey"),
  ]);
  await waitFor(serve, "listening", 20000);
  run("docker", [
    "exec",
    pgName,
    "psql",
    "-U",
    "postgres",
    "-d",
    "pqtrail",
    "-c",
    `INSERT INTO projects (id, name) VALUES ('proj', 'F4 uçtan uca'), ('proj2', 'empty');
     INSERT INTO principals (id, issuer, subject) VALUES ('ada', '${issuer}', 'ada');
     INSERT INTO role_bindings (id, principal_id, project_id, role_name) VALUES
       ('b-view', 'ada', 'proj', 'viewer'),
       ('b-view2', 'ada', 'proj2', 'viewer'),
       ('b-scan', 'ada', 'proj', 'scanner');`,
  ]);
  const token = await pkceToken();
  const pkg = readFileSync(join(demo, "f4-package.json"), "utf8");
  const upload = await fetch("http://127.0.0.1:8080/v1/projects/proj/scans", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
      "Idempotency-Key": "e2e-scan-1",
    },
    body: JSON.stringify({ evidencePackage: pkg }),
  });
  if (upload.status !== 202) {
    throw new Error("upload " + upload.status + " " + (await upload.text()));
  }
}

async function login(page) {
  await page.goto(ui + "/", { waitUntil: "networkidle" });
  await page.getByRole("button", { name: /Sign in|Anmelden/ }).click();
  await page.getByLabel("Subject").waitFor({ timeout: 10000 });
  await page.getByLabel("Subject").fill("ada");
  await page.getByRole("button", { name: "Continue" }).click();
  try {
    await page.getByRole("heading", { name: /Overview|Überblick/ }).waitFor({ timeout: 20000 });
  } catch (err) {
    console.error("login url", page.url());
    console.error("login body", (await page.locator("body").innerText()).slice(0, 1500));
    throw err;
  }
}

// Anchored: "not verified in this browser" must not count as verified.
const sealOn = /^Verified in this browser( · |$)/;
const sealOff = /^Read from package — not verified in this browser$/;

/** The header seal, which every screen shows. */
async function sealSays(page, text) {
  await page.locator(".seal-compact .seal-source").filter({ hasText: text }).waitFor({ timeout: 60000 });
}

async function verifyApiPackage(page) {
  await page.getByRole("link", { name: /Evidence|Nachweis/ }).click();
  await page.getByRole("button", { name: /Verify package from the API|Paket von der API prüfen/ }).click();
  await sealSays(page, sealOn);
}

/** A readable package whose signed evaluation was changed. */
function forgePackage(text) {
  const pkg = JSON.parse(text);
  const bundle = JSON.parse(pkg.bundle);
  const evaluation = JSON.parse(Buffer.from(bundle.artifacts.evaluation, "base64").toString("utf8"));
  evaluation.results[0].findings[0].severity = "low";
  bundle.artifacts.evaluation = Buffer.from(JSON.stringify(evaluation), "utf8").toString("base64");
  return JSON.stringify({ ...pkg, bundle: JSON.stringify(bundle) });
}

/** Waits until no API request is open, so the next mount sends a new one through page.route. */
function apiIdle(page) {
  const open = new Set();
  let quietSince = Date.now();
  const isAPI = (req) => req.url().includes("/v1/");
  const done = (req) => {
    if (open.delete(req)) quietSince = Date.now();
  };
  page.on("request", (req) => {
    if (isAPI(req)) open.add(req);
  });
  page.on("requestfinished", done);
  page.on("requestfailed", done);
  return async () => {
    const startAt = Date.now();
    while (open.size > 0 || Date.now() - quietSince < 300) {
      if (Date.now() - startAt > 30000) throw new Error("API requests did not settle");
      await page.waitForTimeout(50);
    }
  };
}

async function sealBinding(page, settled) {
  const valid = page.getByText("Browser: valid").first();
  const open = (name) => page.getByRole("link", { name }).click();
  const sealedFindings = async () => {
    await open("Findings");
    await sealSays(page, sealOn);
    await valid.waitFor();
  };

  // Another project, and back: the result does not travel.
  await sealedFindings();
  await page.locator(".seal-compact").getByText("Revocations not checked").waitFor();
  await page.locator(".project-select select").selectOption("proj2");
  await sealSays(page, sealOff);
  await page.locator(".project-select select").selectOption("proj");
  await page.getByText("Browser: not verified").first().waitFor();
  await sealSays(page, sealOff);
  await valid.waitFor({ state: "detached" });

  // Same fingerprint, other severity: the row and its lane lose their match, the seal stays.
  await verifyApiPackage(page);
  await open("Quantum timeline");
  const lane = page.locator(".asset-lanes li").filter({ has: page.getByText("MD5", { exact: true }) });
  await lane.waitFor();
  await lane.locator(".server-data").waitFor({ state: "detached" });
  await sealedFindings();
  await settled();
  const findings = "**/v1/projects/proj/findings*";
  await page.route(findings, async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, items: body.items.map((f) => ({ ...f, severity: "low" })) } });
  });
  await open("Quantum timeline");
  await lane.locator(".server-data").waitFor();
  await open("Findings");
  await page.getByText("CRIT critical").first().waitFor({ state: "detached" });
  await valid.waitFor({ state: "detached" });
  await page.getByText("server data, not verified").first().waitFor();
  await sealSays(page, sealOn);
  await settled();
  await page.unrouteAll({ behavior: "wait" });

  // The server swaps the package after verification: the seal goes out.
  await open("Overview");
  await sealedFindings();
  await settled();
  await page.route("**/evidence-package", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { package: forgePackage(body.package) } });
  });
  await open("Overview");
  await sealSays(page, sealOff);
  await open("Findings");
  await page.getByText("Browser: not verified").first().waitFor();
  await valid.waitFor({ state: "detached" });
  await settled();
  await page.unrouteAll({ behavior: "wait" });
}

async function axeClean(page, name) {
  const results = await new AxeBuilder({ page }).analyze();
  const bad = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  if (bad.length) {
    throw new Error(name + " axe " + bad.map((v) => v.id).join(","));
  }
}

async function main() {
  spawnSync("docker", ["rm", "-f", pgName], { stdio: "ignore" });
  run("make", ["-C", root, "build"]);
  run("node", ["scripts/prepare.mjs"], { cwd: app });
  run("npx", ["--no-install", "tsc", "-p", "tsconfig.json", "--noEmit"], { cwd: app });
  run("npx", ["--no-install", "vite", "build"], { cwd: app });
  await seed();
  const preview = start("npx", ["--no-install", "vite", "preview"], { cwd: app });
  await waitHTTP(ui + "/", 20000);

  const browser = await chromium.launch({ channel: process.env.PQTRAIL_CHROME_CHANNEL ?? "chrome" });
  const context = await browser.newContext();
  const page = await context.newPage();
  const settled = apiIdle(page);
  try {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(ui + "/", { waitUntil: "networkidle" });
    await page.getByRole("button", { name: /Sign in|Anmelden/ }).waitFor();
    await login(page);

    const stored = await page.evaluate(() => ({
      local: { ...localStorage },
      session: { ...sessionStorage },
    }));
    const blob = JSON.stringify(stored);
    if (blob.includes("access_token") || /eyJ/.test(blob)) {
      throw new Error("token found in web storage");
    }

    await page.getByRole("link", { name: /Inventory|Inventar/ }).click();
    await page.getByRole("heading", { name: /Inventory|Inventar/ }).waitFor();
    await page.getByRole("link", { name: /Dependency graph|Abhängigkeitsgraph/ }).click();
    await page.getByRole("heading", { name: /Dependency graph|Abhängigkeitsgraph/ }).waitFor();
    if (await page.getByText(/This screen is specified for F5-1|Dieser Bildschirm ist für F5-1/).count()) {
      throw new Error("graph is still a placeholder");
    }
    await page.getByRole("link", { name: /Quantum timeline|Quanten-Zeitplan/ }).click();
    await page.getByText("2029-12-31").first().waitFor();
    await page.getByText(/BaFin AM 11\/2026, 3.4 \(Priorisierung\)/).first().waitFor();
    await page.getByText(/x \+ y|Mosca/).first().waitFor();
    await page.getByRole("link", { name: /Findings|Befunde/ }).click();
    try {
      await page.getByText(/Browser: not verified|Browser: nicht geprüft/).first().waitFor();
    } catch (err) {
      console.error("findings body", (await page.locator("body").innerText()).slice(0, 2000));
      throw err;
    }
    await page.getByRole("link", { name: /Decisions|Entscheidungen/ }).click();
    await page.getByRole("heading", { name: /Decisions|Entscheidungen/ }).waitFor();
    await page.getByText(/pqtrail request/).first().waitFor();
    await page.getByText(/pqtrail revoke/).first().waitFor();
    await page.getByRole("link", { name: /Evidence|Nachweis/ }).click();
    await page.getByRole("button", { name: /Verify package from the API|Paket von der API prüfen/ }).click();
    await page.getByText(/Verified in this browser|In diesem Browser geprüft/).first().waitFor({ timeout: 60000 });
    await page.getByRole("link", { name: /Findings|Befunde/ }).click();
    await page.getByText(/Browser: valid|Browser: gültig/).first().waitFor();
    await sealBinding(page, settled);
    await page.getByRole("link", { name: /Scan history|Scanverlauf/ }).click();
    await page.getByRole("heading", { name: /Scan history|Scanverlauf/ }).waitFor();
    if (await page.getByText(/This screen is specified for F5-1|Dieser Bildschirm ist für F5-1/).count()) {
      throw new Error("history is still a placeholder");
    }

    await page.getByLabel(/Language|Sprache/).selectOption("de");
    await page.getByRole("link", { name: /Inventar/ }).click();
    await page.getByRole("columnheader", { name: "Primitiv" }).waitFor();

    await page.goto(ui + "/#/findings", { waitUntil: "networkidle" });
    const hashBeforeSkip = await page.evaluate(() => location.hash);
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: /Skip to content|Zum Inhalt springen/ });
    await skip.focus();
    await page.keyboard.press("Enter");
    const hashAfterSkip = await page.evaluate(() => location.hash);
    if (hashAfterSkip !== hashBeforeSkip) {
      throw new Error("skip link changed the route hash from " + hashBeforeSkip + " to " + hashAfterSkip);
    }
    const contentFocused = await page.evaluate(() => document.activeElement?.id === "content");
    if (!contentFocused) {
      throw new Error("skip link did not focus #content");
    }

    const screens = ["/", "/inventory", "/graph", "/timeline", "/findings", "/decisions", "/verify", "/history"];
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
      for (const hash of screens) {
        await page.goto(ui + "/#" + hash, { waitUntil: "networkidle" });
        await axeClean(page, width + " " + hash);
      }
    }

    await page.goto(ui + "/#/verify", { waitUntil: "networkidle" });
    const fileVisible = await page.locator("input.file-input").isVisible();
    if (!fileVisible) {
      throw new Error("package file input is not visible");
    }
    await page.getByLabel(/Trust root|Vertrauenswurzel/).waitFor();

    // The witnessed sample passes with the sample keys. It is not the package on screen, so the seal stays off.
    await page.getByLabel(/Trust root|Vertrauenswurzel/).selectOption("sample");
    await page.locator("input.file-input").setInputFiles(join(root, "demo/wasm-verify/valid-package.json"));
    await page.getByText(/different package than|anderes Paket als/).waitFor({ timeout: 60000 });
    const passed = await page.locator(".step-rail .status-passed").count();
    if (passed !== 7) {
      throw new Error("witnessed sample passed " + passed + " of 7 checks");
    }
    if (await page.getByText(/without a witness key|ohne Zeugenschlüssel/).count()) {
      throw new Error("witnessed sample is described as unwitnessed");
    }
    await sealSays(page, /^Aus dem Paket gelesen — in diesem Browser nicht geprüft$/);

    await page.getByRole("button", { name: /beschädigte|Verify corrupted|Beschädigte/ }).click();
    await page.getByText(/without a witness key|ohne Zeugenschlüssel/).waitFor();
    await page.locator(".step-rail .step-failed").filter({ hasText: "Ed25519" }).waitFor({ timeout: 60000 });
    try {
      await page.getByText(/Failed|Abgelehnt|fehlgeschlagen|Verification failed|Prüfung fehlgeschlagen/).first().waitFor({
        timeout: 60000,
      });
    } catch (err) {
      console.error("corrupt body", (await page.locator("body").innerText()).slice(0, 3000));
      throw err;
    }
  } finally {
    await browser.close();
    preview.kill("SIGTERM");
  }
}

main()
  .then(() => {
    stopAll();
    console.log("e2e ok");
  })
  .catch((err) => {
    console.error(err);
    stopAll();
    process.exit(1);
  });
