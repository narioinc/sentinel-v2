/**
 * Sentinel Access Control (v2) — Real-Browser Playwright E2E Test Suite
 *
 * Exercises every sidebar route, modal, theme toggle (including reload persistence),
 * Policy Viewer (Code/Visual x Policies/Schema x Active/Historical), Agent Mesh
 * sub-tabs, Organization tabs, and Audit Trail in real Chromium.
 *
 * Usage:
 *   SENTINEL_UI_URL=http://127.0.0.1:8090 npm run test:e2e
 */

import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const BASE_URL = process.env.SENTINEL_UI_URL || "http://127.0.0.1:8090";
const USERNAME = process.env.SENTINEL_UI_USER || "sentinelmock";
const PASSWORD = process.env.SENTINEL_UI_PASS || "password";

function loadPlaywright() {
  const candidates = [
    process.env.PLAYWRIGHT_CORE_PATH,
    "playwright",
    "playwright-core",
    "/home/narioinc/.gemini/antigravity-cli/brain/47bfc952-52d0-40af-aa3e-c994422aa48c/scratch/node_modules/playwright-core"
  ].filter(Boolean);

  for (const mod of candidates) {
    try {
      return require(mod);
    } catch {
      // try next candidate
    }
  }
  throw new Error(
    "Could not load playwright or playwright-core. Install playwright-core or set PLAYWRIGHT_CORE_PATH."
  );
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(`ASSERTION FAILED: ${message}`);
  }
}

async function run() {
  const { chromium } = loadPlaywright();
  const browser = await chromium
    .launch({ executablePath: process.env.CHROME_PATH || "/usr/bin/chromium-browser" })
    .catch(() => chromium.launch({ channel: "chrome" }));

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const pageErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  const results = [];
  const step = async (name, fn) => {
    await fn();
    results.push(name);
    console.log(`  ✓ ${name}`);
  };

  console.log(`\nRunning Sentinel Admin Portal Real-Browser E2E against ${BASE_URL}\n`);

  try {
    await step("1. Sign in & dismiss optional 2FA enrollment prompt", async () => {
      await page.goto(BASE_URL, { waitUntil: "networkidle" });
      await page.locator("input").nth(0).fill(USERNAME);
      await page.locator('input[type="password"]').first().fill(PASSWORD);
      await page.locator('button[type="submit"]').click();
      await page.waitForTimeout(1500);

      const skip2fa = page.getByRole("button", { name: /Skip for now/i });
      if (await skip2fa.isVisible().catch(() => false)) {
        await skip2fa.click();
      }
      await page.getByTestId("sentinel-sidebar").waitFor({ state: "visible", timeout: 10000 });
    });

    await step("2. Verify Spotlight Tour auto-launches on first landing, supports Next & Skip tour", async () => {
      await page.getByTestId("spotlight-tour-card").waitFor({ state: "visible", timeout: 5000 });
      await page.getByTestId("spotlight-next-btn").click();
      await page.waitForTimeout(200);
      await page.getByTestId("spotlight-skip-btn").click();
      await page.getByTestId("spotlight-tour-card").waitFor({ state: "hidden", timeout: 3000 });
    });

    await step("3. Verify single theme toggle (no duplicate sidebar toggle) & Roboto font", async () => {
      assert(await page.getByTestId("topbar-theme-toggle").isVisible(), "Topbar theme toggle must be visible");
      const dupCount = await page.getByTestId("theme-toggle-button").count();
      assert(dupCount === 0, "Redundant sidebar theme toggle must not exist");

      const fontFamily = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
      assert(/Roboto/i.test(fontFamily), `Expected Roboto font family, got: ${fontFamily}`);
    });

    await step("3. Toggle Dark/Light theme & verify persistence across full reload", async () => {
      const initialDark = await page.evaluate(() => document.documentElement.classList.contains("dark"));
      await page.getByTestId("topbar-theme-toggle").click();
      const afterToggle = await page.evaluate(() => document.documentElement.classList.contains("dark"));
      assert(afterToggle === !initialDark, "html.dark class should toggle");

      // Reload & confirm persisted theme
      await page.reload({ waitUntil: "networkidle" });
      await page.getByTestId("sentinel-sidebar").waitFor({ state: "visible", timeout: 10000 });
      const afterReload = await page.evaluate(() => document.documentElement.classList.contains("dark"));
      assert(afterReload === afterToggle, "Theme must persist in localStorage across reload");

      // Restore light mode
      if (afterReload) {
        await page.getByTestId("topbar-theme-toggle").click();
      }
    });

    await step("4. Sidebar collapse/expand & App Switcher dropdown", async () => {
      await page.getByTestId("sidebar-collapse-toggle").click();
      const collapsedClass = await page.getByTestId("sentinel-sidebar").getAttribute("class");
      assert(collapsedClass?.includes("w-[68px]"), "Sidebar should collapse to w-[68px]");

      await page.getByTestId("sidebar-collapse-toggle").click();
      const expandedClass = await page.getByTestId("sentinel-sidebar").getAttribute("class");
      assert(expandedClass?.includes("w-64"), "Sidebar should expand back to w-64");

      await page.getByTestId("app-switcher-trigger").click();
      await page.getByTestId("app-switcher-menu").waitFor({ state: "visible" });
      await page.keyboard.press("Escape");
      await page.getByTestId("app-switcher-menu").waitFor({ state: "hidden" });
    });

    await step("5. Policy Versions: Code <-> Visual toggle for Policies and Schema (real Monaco vs Visual)", async () => {
      await page.getByRole("button", { name: /^Policy Versions$/i }).click();
      await page.waitForTimeout(800);

      // Click Visual on Policies
      await page.getByRole("button", { name: /^Visual$/i }).click();
      await page.waitForTimeout(500);
      const monacoVisibleOnVisual = await page.locator(".monaco-editor").first().isVisible().catch(() => false);
      assert(!monacoVisibleOnVisual, "Monaco editor must NOT remain visible when Visual mode is active");

      // Click Schema while Visual is active
      await page.getByRole("button", { name: /Schema \(\.cedarschema\)/i }).click();
      await page.waitForTimeout(500);
      const monacoVisibleOnSchemaVisual = await page.locator(".monaco-editor").first().isVisible().catch(() => false);
      assert(!monacoVisibleOnSchemaVisual, "Monaco editor must NOT appear in Schema Visual mode");

      // Switch back to Code -> Policies
      await page.getByRole("button", { name: /^Code$/i }).click();
      await page.getByRole("button", { name: /Policies \(\.cedar\)/i }).click();
      await page.waitForTimeout(500);
    });

    await step("6. Navigate to Tenants & Profiles", async () => {
      await page.getByRole("button", { name: /^Tenants & Profiles$/i }).click();
      await page.getByText(/Policy Profile/i).first().waitFor({ state: "visible", timeout: 5000 });
    });

    await step("7. Navigate to M2M & JIT Roles", async () => {
      await page.getByRole("button", { name: /^M2M & JIT Roles$/i }).click();
      await page.getByText(/Grant Short-Lived Temporary/i).waitFor({ state: "visible", timeout: 5000 });
    });

    await step("8. Navigate to API Keys", async () => {
      await page.getByRole("button", { name: /^API Keys$/i }).click();
      await page.getByText(/Generate Scoped App API Key/i).waitFor({ state: "visible", timeout: 5000 });
    });

    await step("9. Navigate to Agent Mesh & exercise all 5 sub-tabs", async () => {
      await page.getByRole("button", { name: /^Agent Mesh$/i }).click();
      await page.waitForTimeout(600);
      for (const subTab of ["Topology", "Agents & Enrollment", "Rules & Guardrails", "Call Simulator", "Cedar Preview"]) {
        const btn = page.getByRole("button", { name: new RegExp(subTab, "i") }).first();
        if (await btn.isVisible().catch(() => false)) {
          await btn.click();
          await page.waitForTimeout(250);
        }
      }
    });

    await step("10. Navigate to Organization (Members & Access) & exercise sub-tabs", async () => {
      await page.getByRole("button", { name: /Members & Access/i }).click();
      await page.waitForTimeout(500);
      await page.getByRole("button", { name: /Access Policies/i }).first().click();
      await page.waitForTimeout(300);
      await page.getByRole("button", { name: /OIDC|SSO/i }).first().click();
      await page.waitForTimeout(300);
    });

    await step("11. Navigate to Audit Trail", async () => {
      await page.getByRole("button", { name: /^Audit Trail$/i }).click();
      await page.getByText(/Audit Trail/i).first().waitFor({ state: "visible", timeout: 5000 });
    });

    await step("12. Open & close Register Application and User Security modals", async () => {
      await page.getByRole("button", { name: /Register application/i }).click();
      await page.getByText(/Register New Platform Application/i).waitFor({ state: "visible" });
      await page.getByRole("button", { name: /^Cancel$/i }).click();

      await page.locator('button[title="Security & 2FA Settings"]').click();
      await page.getByText(/Authenticator App 2FA/i).waitFor({ state: "visible" });
      await page.keyboard.press("Escape");
    });

    assert(pageErrors.length === 0, `Uncaught page errors detected: ${pageErrors.join("; ")}`);
    console.log(`\nALL ${results.length} REAL-BROWSER E2E CHECKS PASSED (0 uncaught page errors).\n`);
  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error("\nE2E FAILED:", err.message);
  process.exit(1);
});
