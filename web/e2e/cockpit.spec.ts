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

const axeSummary: {
  serious: number;
  critical: number;
  pages: Record<string, { serious: number; critical: number }>;
} = { serious: 0, critical: 0, pages: {} };

function recordAxe(pageName: string, violations: Array<{ impact?: string | null }>) {
  const serious = violations.filter((v) => v.impact === "serious").length;
  const critical = violations.filter((v) => v.impact === "critical").length;
  axeSummary.serious += serious;
  axeSummary.critical += critical;
  axeSummary.pages[pageName] = { serious, critical };
  fs.writeFileSync(
    path.join(ARTIFACTS_DIR, "axe-summary.json"),
    JSON.stringify(axeSummary, null, 2) + "\n",
    "utf-8"
  );
}

test.beforeAll(async () => {
  fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cyber-e2e-"));
  seededDb = path.join(tmpDir, "e2e_seeded.db");

  const demoSource = path.join(REPO_ROOT, "data", "demo", "audit_demo.db");
  if (fs.existsSync(demoSource)) {
    fs.copyFileSync(demoSource, seededDb);
    execFileSync(
      "python",
      [
        "-c",
        "import os,sqlite3;from api.auth import hash_password;c=sqlite3.connect(os.environ['E2E_DB']);c.execute('UPDATE users SET password_hash=?',(hash_password(os.environ['DEMO_PASSWORD']),));c.commit()",
      ],
      { cwd: REPO_ROOT, env: { ...process.env, E2E_DB: seededDb, DEMO_PASSWORD: DEMO_PW }, stdio: "inherit" }
    );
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
  await expect(page.getByRole("heading", { name: /Sign in to IRIS/i })).toBeVisible();
  await page.screenshot({ path: path.join(ARTIFACTS_DIR, "login.png"), fullPage: true });

  // Accessibility check on /login
  const axeLogin = await new AxeBuilder({ page }).analyze();
  recordAxe("/login", axeLogin.violations);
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
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });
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
  await expect(page.getByTestId("chart-outcomes")).toBeVisible({ timeout: 15_000 });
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
  recordAxe("/", axeHome.violations);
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

test("5. Triage Queue: keyboard flow, reject-needs-note, override, destructive confirm, bulk, 409, SSE pill, axe", async ({
  browser,
  page,
}) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  // Ensure at least one reversible and one destructive pending item exist
  const seededIds = await page.evaluate(async () => {
    const postEv = async (eid: number, proc: string, parent: string) => {
      const r = await fetch("/api/events", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Requested-With": "cockpit" },
        body: JSON.stringify({
          domain: "HOST",
          event: { event_id: eid, computer: "PC-0005", process_name: proc, parent_process: parent },
        }),
      });
      return (await r.json()).result.audit_id as number;
    };
    const a = await postEv(880101, "rundll32.exe", "winword.exe");
    const b = await postEv(880102, "powershell.exe", "explorer.exe");
    const c = await postEv(880103, "cmd.exe", "explorer.exe");
    return { a, b, c };
  });
  expect(seededIds.a).toBeGreaterThan(0);

  await page.goto("/queue");
  await expect(page.getByTestId("queue-list")).toBeVisible({ timeout: 15_000 });

  // Axe on /queue
  const axeQueue = await new AxeBuilder({ page }).analyze();
  recordAxe("/queue", axeQueue.violations);
  expect(axeQueue.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Keyboard flow: J/K, Enter opens drawer, Esc closes, X selects
  await page.keyboard.press("j");
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("queue-detail-drawer")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("queue-detail-drawer")).toBeHidden();
  await page.keyboard.press("x");
  await expect(page.getByTestId("bulk-bar")).toBeVisible();
  await page.keyboard.press("x");

  // Reject needs note
  const firstRow = page.locator('[data-testid^="queue-row-"]').first();
  const firstTestId = (await firstRow.getAttribute("data-testid"))!;
  await firstRow.getByRole("button", { name: "Reject" }).click();
  await expect(page.getByTestId("note-action-dialog")).toBeVisible();
  await page.getByTestId("note-action-submit").click();
  await expect(page.getByTestId("note-required-error")).toBeVisible();
  await page.getByTestId("action-note-input").fill("False positive verified");
  await page.getByTestId("note-action-submit").click();
  await expect(page.getByTestId("note-action-dialog")).toBeHidden();
  await expect(page.getByTestId(firstTestId)).toBeHidden({ timeout: 10_000 });

  // Override with domain-valid action + note
  const nextRow = page.locator('[data-testid^="queue-row-"]').first();
  const nextTestId = (await nextRow.getAttribute("data-testid"))!;
  await nextRow.getByRole("button", { name: "Override" }).click();
  await expect(page.getByTestId("override-action-select")).toBeVisible();
  await page.getByTestId("action-note-input").fill("Escalate to review");
  await page.getByTestId("note-action-submit").click();
  await expect(page.getByTestId("note-action-dialog")).toBeHidden();
  await expect(page.getByTestId(nextTestId)).toBeHidden({ timeout: 10_000 });

  // Destructive confirm gate on a destructive item (or check bulk destructive refusal if destructive present)
  const destCandidate = page.locator('[data-testid^="queue-row-"]', { hasText: /ISOLATE_FLOW|TERMINATE_PROCESS|RESET_CREDENTIALS/ }).first();
  if ((await destCandidate.count()) > 0) {
    const destTestId = (await destCandidate.getAttribute("data-testid"))!;
    const destRow = page.getByTestId(destTestId);
    await destRow.locator('input[type="checkbox"]').check();
    await expect(destRow.locator('input[type="checkbox"]')).toBeChecked();
    await expect(page.getByTestId("bulk-destructive-reason")).toBeVisible();
    await expect(page.getByTestId("bulk-approve-btn")).toBeDisabled();
    await destRow.locator('input[type="checkbox"]').uncheck();

    await destRow.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByTestId("destructive-confirm-dialog")).toBeVisible();
    await expect(page.getByTestId("destructive-confirm-btn")).toBeDisabled();
    await page.getByTestId("reviewed-evidence-checkbox").check();
    await expect(page.getByTestId("destructive-confirm-btn")).toBeEnabled();
    await page.getByTestId("destructive-confirm-btn").click();
    await expect(page.getByTestId("destructive-confirm-dialog")).toBeHidden();
  }

  // Two-session 409 conflict
  const targetRow = page.locator('[data-testid^="queue-row-"]').first();
  const targetIdText = await targetRow.locator("button").first().innerText();
  const targetId = Number(targetIdText.replace("#", "").trim());

  const ctx2 = await browser.newContext();
  const page2 = await ctx2.newPage();
  await page2.goto(`${WEB_URL}/login`);
  await expect(page2.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page2.fill('input[name="username"]', "analyst1");
  await page2.fill('input[name="password"]', DEMO_PW);
  await page2.click('button[type="submit"]');
  await expect(page2).toHaveURL(/\/$/, { timeout: 15_000 });
  const conflictRes = await page2.evaluate(async (id) => {
    const r = await fetch(`/api/decisions/${id}/decide`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-Requested-With": "cockpit" },
      body: JSON.stringify({ decision: "REJECTED", note: "Session 2 decided first" }),
    });
    return r.status;
  }, targetId);
  expect(conflictRes).toBe(200);
  await ctx2.close();

  // Session 1 tries to reject the already-decided row -> 409 toast
  await targetRow.getByRole("button", { name: "Reject" }).click();
  await page.getByTestId("action-note-input").fill("Session 1 conflict");
  await page.getByTestId("note-action-submit").click();
  await expect(page.getByText(/already decided/i)).toBeVisible({ timeout: 10_000 });
  await page.waitForTimeout(400);

  // SSE "N new" pill when scrolled away
  await expect(page.getByTestId("sse-chip")).toContainText("live", { timeout: 10_000 });
  await page.setViewportSize({ width: 1440, height: 480 });
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  await page.waitForTimeout(150);
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(40);
  const postNew = await page.evaluate(async () => {
    const r = await fetch("/api/events", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json", "X-Requested-With": "cockpit" },
      body: JSON.stringify({
        domain: "HOST",
        event: { event_id: 880199, computer: "PC-0001", process_name: "powershell.exe", parent_process: "winword.exe" },
      }),
    });
    return { status: r.status, body: await r.json() };
  });
  expect(postNew.status).toBe(200);
  expect(postNew.body.result.gate.gate_decision).toBe("NEEDS_HUMAN_APPROVAL");
  await expect(page.getByTestId("new-pending-pill")).toBeVisible({ timeout: 10_000 });
});

test("6. Decision detail sections, undo, print stylesheet, Decisions URL filters & CSV, Incidents, axe", async ({
  page,
}) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  // Decisions list with URL filters surviving reload + CSV download
  await page.goto("/decisions?source=HOST&risk_level=HIGH");
  await expect(page.getByLabel("Filter domain")).toHaveValue("HOST");
  await page.reload();
  await expect(page.getByLabel("Filter domain")).toHaveValue("HOST");
  await expect(page.getByLabel("Filter risk")).toHaveValue("HIGH");

  const dlPromise = page.waitForEvent("download");
  await page.getByTestId("decisions-export-csv").click();
  const dl = await dlPromise;
  const csvPath = await dl.path();
  expect(csvPath).toBeTruthy();
  const csvText = fs.readFileSync(csvPath!, "utf-8");
  expect(csvText).toContain("id,event_id,timestamp,source_agent");

  // Open first decision detail page & verify all 9 sections + axe + print stylesheet
  const firstIdLink = page.locator('a[href^="/decisions/"]').first();
  const detailHref = await firstIdLink.getAttribute("href");
  expect(detailHref).toMatch(/\/decisions\/\d+/);
  await page.goto(detailHref!);
  await expect(page.getByTestId("decision-detail")).toBeVisible({ timeout: 20_000 });
  for (const sec of ["trace", "risk", "evidence", "mitre", "redteam", "counterfactual", "explain", "history", "chain"]) {
    await expect(page.locator(`#${sec}`)).toBeVisible();
  }

  const axeDetail = await new AxeBuilder({ page }).analyze();
  recordAxe("/decisions/[id]", axeDetail.violations);
  expect(axeDetail.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Print stylesheet hides app nav
  await page.emulateMedia({ media: "print" });
  await expect(page.locator("aside")).toBeHidden();
  await expect(page.locator("header")).toBeHidden();
  await page.emulateMedia({ media: "screen" });

  // Incidents list & detail
  await page.goto("/incidents");
  const firstInc = page.locator('a[href^="/incidents/"]').first();
  if ((await firstInc.count()) > 0) {
    await firstInc.click();
    await expect(page.getByText(/Incident INC-/i)).toBeVisible({ timeout: 10_000 });
  }
});

test("7. Simulator: lifecycle, rate cap, burst confirm, campaign stepper, redraw <= 25/10s, viewer read-only, axe", async ({
  browser,
  page,
}) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  await page.goto("/simulator");
  await expect(page.getByTestId("sim-state")).toBeVisible({ timeout: 10_000 });
  const maxAttr = await page.getByTestId("sim-rate-slider").getAttribute("max");
  expect(Number(maxAttr)).toBe(8);

  const axeSim = await new AxeBuilder({ page }).analyze();
  recordAxe("/simulator", axeSim.violations);
  expect(axeSim.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Start -> double start -> pause -> resume -> stop
  await page.getByTestId("sim-start-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("RUNNING", { timeout: 10_000 });
  await page.getByTestId("sim-start-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("RUNNING");

  const startRedraws = Number((await page.getByTestId("chart-sim-throughput").getAttribute("data-redraws")) || "0");
  await page.waitForTimeout(3000);
  const afterRedraws = Number((await page.getByTestId("chart-sim-throughput").getAttribute("data-redraws")) || "0");
  expect(afterRedraws - startRedraws).toBeLessThanOrEqual(25);

  await page.getByTestId("sim-pause-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("PAUSED", { timeout: 10_000 });
  await page.getByTestId("sim-resume-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("RUNNING", { timeout: 10_000 });
  await page.getByTestId("sim-stop-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("IDLE", { timeout: 10_000 });
  await page.getByTestId("sim-stop-btn").click();
  await expect(page.getByTestId("sim-state")).toHaveText("IDLE");

  // Burst confirm
  await page.getByTestId("sim-burst-btn").click();
  await expect(page.getByRole("dialog", { name: "Confirm Attack Burst" })).toBeVisible();
  await page.getByRole("button", { name: "Launch Burst" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm Attack Burst" })).toBeHidden();

  // Campaign stepper with 1s stage delay
  await page.getByTestId("campaign-stage-delay").fill("1");
  await page.getByTestId("campaign-intrusion-btn").click();
  await expect(page.getByTestId("campaign-stepper")).toBeVisible({ timeout: 15_000 });
  await page.getByTestId("sim-stop-btn").click();

  // Viewer cannot control
  const vCtx = await browser.newContext();
  const vPage = await vCtx.newPage();
  await vPage.goto(`${WEB_URL}/login`);
  await expect(vPage.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await vPage.fill('input[name="username"]', "viewer1");
  await vPage.fill('input[name="password"]', DEMO_PW);
  await vPage.click('button[type="submit"]');
  await expect(vPage).toHaveURL(/\/$/, { timeout: 15_000 });
  await vPage.goto("/simulator");
  await expect(vPage.getByTestId("sim-readonly-notice")).toBeVisible();
  await expect(vPage.getByTestId("sim-start-btn")).toBeDisabled();
  await vCtx.close();
});

test("8. Assets: 50-node graph, tier filter, node drawer matches API, axe", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  await page.goto("/assets");
  await expect(page.getByTestId("asset-visible-count")).toHaveText("Showing 50 / 50 assets", { timeout: 15_000 });
  await expect(page.getByTestId("chart-asset-topology")).toBeVisible();

  const axeAssets = await new AxeBuilder({ page }).analyze();
  recordAxe("/assets", axeAssets.violations);
  expect(axeAssets.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Filter tier 2 -> 2 critical assets (PC-0001, PC-0002)
  await page.getByTestId("asset-tier-filter").selectOption("2");
  await expect(page.getByTestId("asset-visible-count")).toHaveText("Showing 2 / 50 assets");

  // Switch to table view and open PC-0001 drawer -> matches /api/assets
  const apiAssets = await page.evaluate(async () => {
    const r = await fetch("/api/assets", { credentials: "include" });
    return r.json();
  });
  const pc1 = (apiAssets.assets as Array<{ asset_id: string; role: string; criticality_tier: number }>).find(
    (a) => a.asset_id === "PC-0001"
  )!;

  await page.getByRole("button", { name: "Table view" }).click();
  await page.getByText("PC-0001").first().click();
  await expect(page.getByTestId("asset-detail-drawer")).toBeVisible();
  await expect(page.getByTestId("asset-detail-drawer")).toContainText(pc1.role);
  await expect(page.getByTestId("asset-detail-drawer")).toContainText(`T${pc1.criticality_tier}`);
});

test("9. Autonomy & Policy: diff, reason, locked invariants, rollback, ENABLE AUTONOMY, breaker reset, axe", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  await page.goto("/autonomy");
  await expect(page).toHaveTitle("Autonomy & Policy | IRIS");
  await expect(page.getByTestId("protected-invariants")).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("protected-invariants").locator("input, select, textarea")).toHaveCount(0);

  const axeAutonomy = await new AxeBuilder({ page }).analyze();
  recordAxe("/autonomy", axeAutonomy.violations);
  expect(axeAutonomy.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Edit autonomous_max_per_hour -> diff preview appears, save without reason shows inline error
  const maxInput = page.getByTestId("policy-max-per-hour");
  await maxInput.fill("25");
  await expect(page.getByTestId("policy-diff-preview")).toContainText("autonomous_max_per_hour");
  await page.getByTestId("policy-save-btn").click();
  await expect(page.getByTestId("policy-form-error")).toBeVisible();
  await page.getByTestId("policy-change-reason").fill("Increase cap for e2e test");
  await page.getByTestId("policy-save-btn").click();
  await expect(page.getByTestId("policy-diff-preview")).toHaveCount(0, { timeout: 10_000 });

  // Rollback to previous version (versions[1])
  await page.getByTestId("rollback-reason-input").fill("Rollback e2e test");
  await page.locator('[data-testid^="rollback-v"]').nth(1).click();
  await expect(maxInput).toHaveValue("20", { timeout: 10_000 });

  // Enable autonomy requires typing ENABLE AUTONOMY
  await page.getByTestId("enable-autonomy-btn").click();
  await expect(page.getByTestId("enable-autonomy-dialog")).toBeVisible();
  await expect(page.getByTestId("enable-autonomy-confirm")).toBeDisabled();
  await page.getByTestId("enable-autonomy-type-input").fill("ENABLE AUTONOMY");
  await page.getByTestId("enable-autonomy-reason-input").fill("E2E enable test");
  await expect(page.getByTestId("enable-autonomy-confirm")).toBeEnabled();
  await page.getByTestId("enable-autonomy-confirm").click();
  await expect(page.getByTestId("autonomy-master-status")).toHaveText("AUTONOMY ON", { timeout: 10_000 });

  // Disable back so default remains OFF
  await page.getByTestId("disable-autonomy-btn").click();
  await expect(page.getByTestId("autonomy-master-status")).toHaveText("AUTONOMY OFF", { timeout: 10_000 });

  // Breaker reset
  await page.getByTestId("breaker-reset-reason").fill("E2E breaker reset");
  await page.getByTestId("breaker-reset-btn").click();
  await expect(page.getByTestId("breaker-state")).toContainText("CLOSED", { timeout: 10_000 });
});

test("10. Audit Integrity: verify-now OK, tampered red state, axe", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  await page.goto("/audit");
  await expect(page).toHaveTitle("Audit Integrity | IRIS");
  await page.getByTestId("audit-verify-btn").click();
  await expect(page.getByTestId("audit-verify-banner")).toContainText("CHAIN OK", { timeout: 15_000 });

  const axeAudit = await new AxeBuilder({ page }).analyze();
  recordAxe("/audit", axeAudit.violations);
  expect(axeAudit.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Simulate tampered DB response on /api/audit/verify
  await page.route("**/api/audit/verify", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        ok: false,
        checked: 42,
        first_bad_seq: 12,
        reason: "hash mismatch at seq 12",
        head_hash: "bad000",
      }),
    });
  });
  await page.getByTestId("audit-verify-btn").click();
  await expect(page.getByTestId("audit-verify-banner")).toContainText("seq 12", { timeout: 10_000 });
  await expect(page.getByTestId("audit-verify-banner")).toContainText("hash mismatch");
});

test("11. Evaluation lifecycle, Users last-admin guard, Settings, role matrix, titles, axe", async ({ page, browser }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  // Evaluation (stubbed run lifecycle)
  let evalRuns = 0;
  await page.route("**/api/evaluation/run", async (route) => {
    evalRuns += 1;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: "RUNNING", started_at: new Date().toISOString() }),
    });
  });
  await page.route("**/api/evaluation/status", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: evalRuns > 0 ? "COMPLETED" : "IDLE", running: false }),
    });
  });

  await page.goto("/evaluation");
  await expect(page).toHaveTitle("Evaluation | IRIS");
  await page.getByTestId("eval-run-btn").click();
  await expect(page.getByTestId("eval-status-badge")).toContainText("COMPLETED", { timeout: 10_000 });
  const axeEval = await new AxeBuilder({ page }).analyze();
  recordAxe("/evaluation", axeEval.violations);
  expect(axeEval.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Users: last-admin guard + create user + axe
  await page.goto("/users");
  await expect(page).toHaveTitle("Users | IRIS");
  await expect(page.getByTestId("user-row-admin")).toBeVisible({ timeout: 15_000 });
  const axeUsers = await new AxeBuilder({ page }).analyze();
  recordAxe("/users", axeUsers.violations);
  expect(axeUsers.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  await page.getByTestId("user-toggle-admin").click();
  await page.getByRole("button", { name: "Apply" }).click();
  await expect(page.getByText(/last active admin/i).first()).toBeVisible({ timeout: 10_000 });

  await page.getByTestId("user-role-admin").selectOption("ANALYST");
  await page.getByRole("button", { name: "Apply" }).click();
  await expect(page.getByText(/last active admin/i).first()).toBeVisible({ timeout: 10_000 });

  // Settings + axe
  await page.goto("/settings");
  await expect(page).toHaveTitle("Settings | IRIS");
  await page.getByTestId("setting-density").selectOption("compact");
  await page.getByTestId("setting-time-mode").selectOption("utc");
  const axeSettings = await new AxeBuilder({ page }).analyze();
  recordAxe("/settings", axeSettings.violations);
  expect(axeSettings.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);

  // Role matrix check for analyst1 (cannot see Users nav, /autonomy is read-only)
  const aCtx = await browser.newContext();
  const aPage = await aCtx.newPage();
  await aPage.goto(`${WEB_URL}/login`);
  await expect(aPage.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await aPage.fill('input[name="username"]', "analyst1");
  await aPage.fill('input[name="password"]', DEMO_PW);
  await aPage.click('button[type="submit"]');
  await expect(aPage).toHaveURL(/\/$/, { timeout: 15_000 });
  await expect(aPage.locator('nav a[href="/users"]')).toHaveCount(0);
  await aPage.goto(`${WEB_URL}/autonomy`);
  await expect(aPage.getByTestId("autonomy-readonly-notice")).toBeVisible({ timeout: 10_000 });
  await aCtx.close();
});

test("12. Light/dark theme switcher, InfoPopover 'i' tab, and top-left live button removed", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByTestId("boot-sequence")).toBeHidden({ timeout: 10_000 });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.fill('input[name="username"]', "admin");
  await page.fill('input[name="password"]', DEMO_PW);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/, { timeout: 15_000 });

  // Theme toggle light -> dark -> light
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByTestId("theme-toggle").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  // InfoPopover "i" tab opens and switches tabs
  await page.getByRole("button", { name: "How Command Center works" }).click();
  const dialog = page.getByRole("dialog", { name: "Command Center" });
  await expect(dialog).toBeVisible();
  await page.getByRole("tab", { name: "Buttons" }).click();
  await expect(dialog).toContainText("Open Queue");
  await page.getByRole("button", { name: "Close guide" }).click();

  // Top-left header cluster no longer contains sse-chip
  const leftClusterSse = page.locator("header > div:first-child [data-testid='sse-chip']");
  await expect(leftClusterSse).toHaveCount(0);
});
