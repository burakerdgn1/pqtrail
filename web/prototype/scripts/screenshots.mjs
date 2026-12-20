import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "../../../docs/design/screens");
mkdirSync(outDir, { recursive: true });

const base = process.env.PQTRAIL_PROTO_URL ?? "http://127.0.0.1:5174";
const screens = [
  { name: "overview", hash: "#/" },
  { name: "inventory", hash: "#/inventory" },
  { name: "findings", hash: "#/findings" },
  { name: "decisions", hash: "#/decisions" },
  { name: "verify", hash: "#/verify" },
  { name: "timeline", hash: "#/timeline" },
];
const widths = [1440, 1024, 390];
const themes = ["light", "dark"];

const browser = await chromium.launch({
  channel: process.env.PQTRAIL_CHROME_CHANNEL ?? "chrome",
});
const page = await browser.newPage();

for (const theme of themes) {
  for (const width of widths) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 900 });
    for (const screen of screens) {
      await page.goto("about:blank");
      await page.goto(base + "/" + screen.hash, { waitUntil: "networkidle" });
      const themeBtn = page.getByRole("button", { name: /Dark theme|Light theme|Dunkles Thema|Helles Thema/ });
      const htmlTheme = await page.evaluate(() => document.documentElement.dataset.theme || "light");
      if (htmlTheme !== theme) {
        await themeBtn.click();
      }
      if (screen.name === "verify") {
        const demoBtn = page.getByRole("button", { name: /Verify F4 package|F4-Paket prüfen/ });
        if (await demoBtn.count()) {
          await demoBtn.click();
          const content = page.locator("#content");
          await content.getByText("Hybrid signature: Ed25519 and ML-DSA-65 passed", { exact: true }).waitFor({ timeout: 30000 });
          await content.getByText("Computed root matches the checkpoint root.", { exact: true }).waitFor({ timeout: 30000 });
        }
      }
      const file = join(outDir, `${screen.name}-${width}-${theme}.png`);
      await page.screenshot({ path: file, fullPage: true });
    }
  }
}

await browser.close();
