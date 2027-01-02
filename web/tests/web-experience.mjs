import { chromium } from "playwright";
import { resolve } from "node:path";
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
const root = resolve("../internal/webassets/static");
const out = resolve("tests/results");
await mkdir(out, { recursive: true });
const browser = await chromium.launch(
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE }
    : { channel: "chrome" },
);
const hosts = ["Singapore", "Frankfurt", "Tokyo", "Shanghai", "Sydney"].map(
  (name, i) => ({
    id: String(i),
    name,
    user: "admin",
    address: "192.0.2." + (10 + i),
    favorite: i === 3,
    last_used: "2026-12-0" + (5 - i),
    tags: i === 4 ? ["Australia"] : [],
  }),
);
try {
  for (const [width, height, light] of [
    [1280, 800, false],
    [390, 844, false],
    [320, 568, true],
    [844, 390, true],
  ]) {
    const page = await browser.newPage({
      viewport: { width, height },
      isMobile: width < 700,
      hasTouch: width < 700,
      serviceWorkers: "block",
    });
    page.setDefaultTimeout(4000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    let logged = false,
      posts = [];
    if (light)
      await page.addInitScript(() => {
        localStorage.setItem("cloudssh-go-language", "en");
        localStorage.setItem("cloudssh-go-theme", "light");
      });
    await page.route("**/*", async (route) => {
      const u = new URL(route.request().url()),
        p = u.pathname;
      if (u.origin !== "https://local.test") return route.abort();
      if (!p.startsWith("/api/"))
        return route.fulfill({
          path: resolve(root, p === "/" ? "index.html" : p.slice(1)),
        });
      let json = {};
      if (p === "/api/auth/status") json = { initialized: true };
      if (p === "/api/auth/me")
        json = { authenticated: logged, csrf_token: "fake" };
      if (p === "/api/auth/login") {
        logged = true;
        json = { csrf_token: "fake" };
      }
      if (p === "/api/hosts") json = { hosts };
      if (p === "/api/oauth/clients") {
        json = { clients: [
          { id: "client-".padEnd(48, "a"), name: "Codex", approved: true, hosts: ["*"],
            scopes: ["hosts:read", "exec", "shell", "files:read", "files:write", "jobs", "tunnels", "offline_access"] },
          { id: "client-".padEnd(48, "b"), name: "Desktop", hosts: ["0", "1"], scopes: ["exec"] },
        ] };
      }
      if (p === "/api/sessions") {
        if (route.request().method() === "POST") {
          posts.push(route.request().postDataJSON().host_id);
          return route.fulfill({
            status: 409,
            json: { error: { code: "TEST", message: "fixture" } },
          });
        }
        json = { sessions: [] };
      }
      await route.fulfill({ json });
    });
    const snap = async (name) => {
      await page.evaluate(() => document.fonts.ready);
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      await page.screenshot({
        path: resolve(out, "rc6-" + width + "-" + name + ".png"),
        animations: "disabled",
      });
    };
    await page.goto("https://local.test");
    await page.locator(".login-card").waitFor();
    assert.equal(
      await page
        .locator('meta[name="apple-mobile-web-app-title"]')
        .getAttribute("content"),
      "GoSSH",
    );
    await snap("login");
    const pwd = page.locator("#login-password");
    await pwd.fill("dummy");
    await page.locator(".password-box button").click();
    assert.equal(await pwd.getAttribute("type"), "text");
    await page.locator(".password-box button").click();
    assert.equal(await pwd.getAttribute("type"), "password");
    await page.locator(".login-card .primary").click();
    await page.locator(".quick-host").first().waitFor();
    assert.equal(
      await page.title(),
      light ? "Terminal workspace · GoSSH" : "终端工作区 · GoSSH",
    );
    assert.deepEqual(
      await page.locator(".quick-host strong").allTextContents(),
      ["Shanghai", "Singapore", "Frankfurt", "Tokyo"],
    );
    await snap("home");
    if (height >= 568)
      assert.ok(
        await page
          .locator(".terminal-empty .actions")
          .evaluate(
            (n) => n.getBoundingClientRect().bottom <= innerHeight - 24,
          ),
      );
    if (width < 700) {
      const s = page.locator("#global-search");
      await s.fill("australia");
      await page.locator(".sidebar.mobile-open").waitFor();
      assert.equal(await page.locator(".host-name").innerText(), "Sydney");
      await snap("search");
      await s.press("Escape");
      assert.ok(await page.locator(".sidebar").evaluate((n) => n.inert));
      await page.locator(".topbar .mobile-only").click();
      await page
        .locator(".drawer-shade")
        .click({ position: { x: width - 9, y: 100 } });
      assert.equal(
        await page
          .locator(".topbar .mobile-only")
          .getAttribute("aria-expanded"),
        "false",
      );
    }
    const go = async (key) => {
      if (width < 700) await page.locator(".topbar .mobile-only").click();
      await page.locator(".nav-button[data-page=" + key + "]").click();
    };
    const fits = async (key) => {
      assert.ok(await page.locator(".page[data-page=" + key + "]").evaluate(
        (n) => n.scrollWidth <= n.clientWidth,
      ), key + " should fit at " + width);
    };
    await go("mcp");
    await page.locator(".client-card summary").first().click();
    await fits("mcp");
    await snap("mcp");
    await go("settings");
    await fits("settings");
    await snap("settings");
    await page.locator(".custom-keys summary").click();
    await fits("settings");
    await go("workspace");
    await page.locator(".new-tab").click();
    assert.equal(await page.locator(".sidebar.mobile-open").count(), 0);
    await page.locator(".dialog input").fill("Tokyo");
    assert.equal(await page.locator(".picker-row").count(), 1);
    await page.keyboard.press("Escape");
    await page.locator(".dialog").waitFor({ state: "hidden" });
    await page.locator(".quick-host").first().click();
    await page.locator(".toast").first().waitFor();
    assert.deepEqual(posts, ["3"]);
    assert.deepEqual(errors, []);
    console.log(
      "PASS",
      width,
      height,
      "login, title, favorites, picker, navigation, quick connect, MCP, settings",
    );
    await page.close();
  }
} finally {
  await browser.close();
}
