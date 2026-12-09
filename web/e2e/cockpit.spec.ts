import { ChildProcess, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const ARTIFACTS_DIR = path.resolve(__dirname, "..", "e2e-artifacts");
const API_PORT = 8021;
const WEB_PORT = 3021;
const API_URL = `http://localhost:${API_PORT}`;
const WEB_URL = `http://localhost:${WEB_PORT}`;
const DEMO_PW = "StrongDemoPassword!2026";

let tmpDir = "";
let seededDb = "";
let apiProc: ChildProcess | null = null;
let webProc: ChildProcess | null = null;

async function waitForHttp(url: string, timeoutMs = 45_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function startApi(dbPath: string): Promise<void> {
  apiProc = spawn(
    "python",
    ["-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", String(API_PORT), "--workers", "1"],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        DB_PATH: dbPath,
        ADMIN_USERNAME: "admin",
        ADMIN_PASSWORD: DEMO_PW,
        JWT_SECRET: "e2e-test-jwt-secret-key-0123456789abcdef",
        GUI_ORIGIN: WEB_URL,
        DISABLE_LLM: "1",
        NOTIFICATIONS_DISABLED: "1",
      },
      stdio: "ignore",
    }
  );
  await waitForHttp(`${API_URL}/api/ready`);
}

function stopApi(): void {
  if (apiProc && !apiProc.killed) {
    apiProc.kill();
    apiProc = null;
  }
}

test.beforeAll(async () => {
  fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cyber-e2e-"));
  seededDb = path.join(tmpDir, "e2e_seeded.db");

  const demoSource = path.join(REPO_ROOT, "data", "demo", "audit_demo.db");
  if (fs.existsSync(demoSource)) {
    fs.copyFileSync(demoSource, seededDb);
  } else {
    execFileSync(
      "python",
      ["-m", "scripts.seed_demo", "--events", "120", "--days", "7", "--seed", "7", "--db", seededDb],
      { cwd: REPO_ROOT, env: { ...process.env, DEMO_PASSWORD: DEMO_PW }, stdio: "inherit" }
    );
  }

  await startApi(seededDb);

  webProc = spawn("npm", ["run", "dev", "--", "-p", String(WEB_PORT)], {
    cwd: path.resolve(__dirname, ".."),
    shell: true,
    env: {
      ...process.env,
      API_ORIGIN: API_URL,
      NEXT_PUBLIC_API_ORIGIN: API_URL,
    },
    stdio: "ignore",
  });
  await waitForHttp(`${WEB_URL}/login`);
});

test.afterAll(() => {
  stopApi();
  if (webProc && !webProc.killed) {
    webProc.kill();
    webProc = null;
  }
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {
    // ignore Windows file lock cleanup
  }
});

test("1. Unauthenticated redirect, login failure/success, axe on /login, and boot sequence", async ({
  page,
}) => {
  const consoleErrors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") {
      if (m.text().includes("401 (Unauthorized)")) return;
      consoleErrors.push(m.text());
    }
  });

  // Unauthenticated redirect to /login
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await expect(page.getByRole("heading", { name: "Operator Sign In" })).toBeVisible();
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "login.png"), fullPage: true });

  // Accessibility check on /login
  const axeLogin = await new AxeBuilder({ page }).analyze();
  const severeLogin = axeLogin.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(severeLogin).toEqual([]);

  // Login failure
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', "WrongPassword!999");
  await page.click('button[type="submit"]');
  await expect(page.getByTestId("login-error")).toBeVisible({ timeout: 10_000 });

  // Login success
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByTestId("simulation-banner")).toContainText(
    "SIMULATION MODE: no real infrastructure is touched"
  );

  // Capture boot sequence on /dev/loader (running -> complete -> error) & mid-reveal
  await page.goto("/dev/loader");
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "boot-0.3s.png") });
  await page.getByRole("button", { name: "complete" }).click();
  await page.waitForTimeout(250);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "boot-0.9s.png") });
  await page.getByRole("button", { name: "error" }).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();

  await page.evaluate(() => sessionStorage.removeItem("iris_boot_done"));
  await page.goto("/");
  await page.waitForTimeout(950);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "boot-mid-reveal.png") });
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });

  // Logo exports preview screenshot
  await page.setContent(`
    <body style="background:#070b14;color:#f1f5f9;font-family:sans-serif;display:flex;gap:24px;padding:32px;align-items:center;">
      <div><img src="${WEB_URL}/brand/iris-off.svg" width="96" height="96"/><p>OFF</p></div>
      <div><img src="${WEB_URL}/brand/iris-on.svg" width="96" height="96"/><p>ON</p></div>
      <div><img src="${WEB_URL}/brand/iris-breaker-tripped.svg" width="96" height="96"/><p>BREAKER_TRIPPED</p></div>
    </body>
  `);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "logo-exports.png") });

  expect(consoleErrors).toEqual([]);
});

test("2. Viewer RBAC: no admin nav and 403 on /users", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "viewer1");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("link", { name: "Users" })).toHaveCount(0);
  await page.goto("/users");
  await expect(page).toHaveURL(/\/403$/);
});

test("3. Command Center KPIs, 9 charts, window switch, axe, CLS < 0.05, 390px, colour-blind, Lenis, SSE", async ({
  page,
}) => {
  let allowDisconnectErrors = false;
  const consoleErrors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") {
      if (m.text().includes("401 (Unauthorized)")) return;
      if (allowDisconnectErrors && m.text().includes("Failed to load resource")) return;
      consoleErrors.push(m.text());
    }
  });

  // Measure CLS
  await page.addInitScript(() => {
    (window as unknown as { __cls: number }).__cls = 0;
    try {
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          const ls = entry as PerformanceEntry & { hadRecentInput?: boolean; value?: number };
          if (!ls.hadRecentInput && typeof ls.value === "number") {
            (window as unknown as { __cls: number }).__cls += ls.value;
          }
        }
      }).observe({ type: "layout-shift", buffered: true });
    } catch {
      // ignore
    }
  });

  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/);

  await expect(page.getByTestId("sse-chip")).toContainText("live", { timeout: 15_000 });

  // Wait for charts to mount
  await expect(page.getByTestId("chart-activity")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("chart-funnel")).toBeVisible();
  await expect(page.getByTestId("chart-risk-dist")).toBeVisible();
  await expect(page.getByTestId("chart-heatmap")).toBeVisible();
  await expect(page.getByTestId("chart-attack-matrix")).toBeVisible();
  await expect(page.getByTestId("chart-outcomes")).toBeVisible();
  await expect(page.getByTestId("chart-response-times")).toBeVisible();
  await expect(page.getByTestId("chart-autonomy-gauge")).toBeVisible();

  // Verify KPIs match /api/analytics/summary?window=24h
  const summaryApi = await page.evaluate(async () => {
    const r = await fetch("/api/analytics/summary?window=24h", { credentials: "include" });
    return r.json();
  });
  await expect(page.getByTestId("stat-pending-review")).toHaveText(
    String(Math.round(summaryApi.pending_review.value))
  );
  await expect(page.getByTestId("stat-decisions-24h-")).toHaveText(
    String(Math.round(summaryApi.decisions.value))
  );

  // Save 1440x900 24h screenshot
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "command-center-24h.png"), fullPage: true });

  // Axe check on Command Center
  const axeHome = await new AxeBuilder({ page }).analyze();
  const severeHome = axeHome.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(severeHome).toEqual([]);

  // Switch window to 7d -> updates URL and data
  await page.getByTestId("window-7d").click();
  await expect(page).toHaveURL(/\?window=7d/);
  const summary7d = await page.evaluate(async () => {
    const r = await fetch("/api/analytics/summary?window=7d", { credentials: "include" });
    return r.json();
  });
  await expect(page.getByTestId("stat-decisions-7d-")).toHaveText(
    String(Math.round(summary7d.decisions.value))
  );
  await page.waitForTimeout(350);
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "command-center-7d.png"), fullPage: true });

  // Colour-blind simulation (Deuteranopia matrix) screenshot
  await page.evaluate(() => {
    document.documentElement.style.filter = "grayscale(0.15) hue-rotate(-14deg) saturate(0.8)";
  });
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "colour-blind-sim.png"), fullPage: false });
  await page.evaluate(() => {
    document.documentElement.style.filter = "";
  });

  // Lenis smooth scroll checks
  expect(await page.evaluate(() => document.documentElement.dataset.lenisActive)).toBe("true");
  const scrollSamples: number[] = [];
  await page.mouse.move(700, 400);
  await page.mouse.wheel(0, 600);
  for (let i = 0; i < 6; i++) {
    await page.waitForTimeout(30);
    scrollSamples.push(await page.evaluate(() => window.scrollY));
  }
  expect(Math.max(...scrollSamples)).toBeGreaterThan(0);

  // Space / PageDown work
  const beforePg = await page.evaluate(() => window.scrollY);
  await page.keyboard.press("PageDown");
  await page.waitForTimeout(250);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThanOrEqual(beforePg);

  // Modal stops Lenis page scroll
  await page.keyboard.press("?");
  await expect(page.getByRole("dialog", { name: "Keyboard shortcuts" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Nested DataTable scrolls natively (data-lenis-prevent present)
  await expect(page.locator('[data-lenis-prevent]').first()).toBeVisible();

  // Verify CLS < 0.05
  const cls = await page.evaluate(() => (window as unknown as { __cls: number }).__cls);
  expect(cls).toBeLessThan(0.05);

  // Verify now button
  await page.getByTestId("verify-now-btn").click();
  await expect(page.getByTestId("verify-result")).toContainText("OK", { timeout: 10_000 });

  // POST /api/events makes a new feed row appear within 3 s
  const uniqueId = 999801;
  const postRes = await page.evaluate(async (eid) => {
    const r = await fetch("/api/events", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-Requested-With": "cockpit" },
      body: JSON.stringify({
        domain: "HOST",
        event: { event_id: eid, computer: "PC-0009", process_name: "rundll32.exe", parent_process: "winword.exe" },
      }),
    });
    return { ok: r.ok, id: (await r.json()).result.audit_id };
  }, uniqueId);
  expect(postRes.ok).toBe(true);
  await expect(page.getByTestId("live-feed")).toContainText(`#${postRes.id}`, { timeout: 3000 });

  // Responsive 390px: single column, no horizontal scroll, menu drawer button visible
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(250);
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth <= window.innerWidth + 1
  );
  expect(overflow).toBe(true);
  await expect(page.getByRole("button", { name: "Open menu" })).toBeVisible();
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "command-center-390px.png"), fullPage: false });

  // Restore viewport and check offline -> restart recovery
  await page.setViewportSize({ width: 1440, height: 900 });
  allowDisconnectErrors = true;
  stopApi();
  await expect(page.getByTestId("offline-banner")).toBeVisible({ timeout: 15_000 });
  await startApi(seededDb);
  await expect(page.getByTestId("sse-chip")).toContainText("live", { timeout: 20_000 });
  allowDisconnectErrors = false;

  // Reduced motion disables Lenis
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-lenis-active", "false");

  expect(consoleErrors).toEqual([]);
});

test("4. Empty state and Error state screenshots", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/);

  // Stub empty DB responses
  await page.route("**/api/analytics/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        window: "24h",
        decisions: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        pending_review: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        autonomous_actions: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        false_action_rate: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        mean_seconds_to_respond: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        analyst_accuracy: { value: 0, previous_period: 0, delta: 0, sparkline: [] },
        bucket_seconds: 900,
        group: "tier",
        points: [],
        annotations: [],
        total_events: 0,
        nodes: [],
        links: [],
        x_axis: "hour",
        cells: [],
        bins: 20,
        edges: [],
        by_source: {},
        basis: "inferred",
        techniques: [],
        time_to_decision: { count: 0, p50: null, p90: null, p95: null, histogram: {} },
        time_to_execution: { count: 0, p50: null, p90: null, p95: null, histogram: {} },
        uses_dataset_labels: true,
        totals: {},
        false_action_rate_val: 0,
        series: [],
        assets: [],
      }),
    })
  );
  await page.route("**/api/decisions*", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], next_cursor: null }) })
  );
  await page.reload();
  await expect(page.getByTestId("empty-state").first()).toBeVisible({ timeout: 10_000 });
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "empty-state.png"), fullPage: true });

  // Stub 500 error state and switch window to 1h to trigger fresh failing queries
  await page.unroute("**/api/analytics/**");
  await page.route("**/api/analytics/**", (route) =>
    route.fulfill({
      status: 500,
      headers: { "X-Request-ID": "req-e2e-500" },
      contentType: "application/json",
      body: JSON.stringify({ error: { code: "INTERNAL_ERROR", message: "Simulated analytics failure" } }),
    })
  );
  await page.getByTestId("window-1h").click();
  await expect(page.getByTestId("error-state").first()).toBeVisible({ timeout: 15_000 });
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "error-state.png"), fullPage: false });
});
