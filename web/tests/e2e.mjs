/* Browser contract tests use a deliberately isolated mock API, never real SSH hosts.
 * Actual SSH/HTTP integration is covered by the Go suite in the parent project.
 * Run: npm ci && npm run build && npm run test:e2e
 * Set PLAYWRIGHT_CHROMIUM_EXECUTABLE=/usr/bin/chromium if using system Chromium.
 */
import { createServer } from "node:http";
import { readFile, mkdir, writeFile, stat } from "node:fs/promises";
import { resolve, extname } from "node:path";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const root = resolve("..", "internal", "webassets", "static");
const out = resolve("tests", "results");
await mkdir(out, { recursive: true });
const calls = [];
const wsInput = [];
const wsControls = [];
const failures = [];
const passed = [];
const started = Date.now();
const hosts = [
  {
    id: "h1",
    name: "US · staging",
    address: "127.0.0.1",
    port: 2222,
    user: "test",
    tags: ["Lab"],
    group: "Test",
    favorite: true,
  },
  {
    id: "h2",
    name: "<img src=x onerror=alert(1)>",
    address: "::1",
    port: 2223,
    user: "test",
    tags: ["XSS"],
    group: "Test",
  },
];
const sessions = [];
const snippets = [
  { id: "n1", name: "Build", group: "Development", command: "go build ./..." },
];
let login = false;
let uploadDigest = "";
let expectedUploadDigest = "";
let uploadedBytes = 0;
let lastWrite = null;
let nextListGate = null;
const json = (res, status, value) => {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
  });
  res.end(JSON.stringify(value));
};
const server = createServer(async (req, res) => {
  try {
    const u = new URL(req.url, "http://localhost");
    if (u.pathname.startsWith("/api/")) {
      let body = "";
      if (u.pathname === "/api/data/upload") {
        const hash = createHash("sha256");
        for await (const chunk of req) {
          uploadedBytes += chunk.length;
          hash.update(chunk);
        }
        uploadDigest = hash.digest("hex");
        return json(res, 200, { state: "succeeded", sha256: uploadDigest });
      }
      for await (const c of req) body += c;
      if (body.length > 5 * 1024 * 1024)
        return json(res, 413, { error: { code: "LIMIT", message: "too big" } });
      const data = body ? JSON.parse(body) : null;
      calls.push({
        method: req.method,
        path: u.pathname,
        data,
        csrf: req.headers["x-csrf-token"],
      });
      if (u.pathname === "/api/auth/status")
        return json(res, 200, { initialized: true, setup_enabled: false });
      if (u.pathname === "/api/auth/login") {
        if (data.password !== "temporary-test-password")
          return json(res, 401, {
            error: { code: "AUTH", message: "Invalid password" },
          });
        login = true;
        res.setHeader(
          "set-cookie",
          "test=yes; HttpOnly; SameSite=Strict; Path=/",
        );
        return json(res, 200, {
          authenticated: true,
          csrf_token: "test-csrf",
          principal: { id: "admin", admin: true },
        });
      }
      if (u.pathname === "/api/auth/me")
        return json(
          res,
          login ? 200 : 401,
          login
            ? {
                authenticated: true,
                csrf_token: "test-csrf",
                principal: { id: "admin", admin: true },
              }
            : { error: { code: "AUTH", message: "Sign in" } },
        );
      if (u.pathname === "/api/auth/logout") {
        login = false;
        return json(res, 200, {});
      }
      if (!login)
        return json(res, 401, { error: { code: "AUTH", message: "Sign in" } });
      if (
        !["GET", "HEAD"].includes(req.method) &&
        req.headers["x-csrf-token"] !== "test-csrf"
      )
        return json(res, 403, {
          error: { code: "CSRF", message: "CSRF missing" },
        });
      if (u.pathname === "/api/hosts" && req.method === "GET")
        return json(res, 200, { hosts });
      if (u.pathname === "/api/hosts" && req.method === "POST") {
        const h = { ...data, id: "h" + (hosts.length + 1) };
        hosts.push(h);
        return json(res, 200, h);
      }
      if (/^\/api\/hosts\/h\d+$/.test(u.pathname) && req.method === "PATCH") {
        const h = hosts.find((h) => u.pathname.endsWith(h.id));
        Object.assign(h, data);
        return json(res, 200, h);
      }
      if (u.pathname === "/api/sessions" && req.method === "GET")
        return json(res, 200, { sessions });
      if (u.pathname === "/api/sessions" && req.method === "POST") {
        const s = {
          id: "s" + (sessions.length + 1),
          host_id: data.host_id,
          state: "connected",
          tmux: data.tmux,
        };
        sessions.push(s);
        return json(res, 200, s);
      }
      if (/^\/api\/sessions\/s\d+\/control$/.test(u.pathname)) {
        if (data.action === "snapshot")
          return json(res, 200, {
            data: "\u001b[2J\u001b[Hscreen restored\r\n",
            cursor: 100,
          });
        if (data.action === "close") {
          const session = sessions.find((s) => u.pathname.endsWith(`/${s.id}/control`));
          if (!session) return json(res, 404, {});
          session.state = "closed";
          return json(res, 200, session);
        }
        return json(res, 200, { writable: data.action === "takeover" });
      }
      if (
        (u.pathname === "/api/snippets" ||
          u.pathname === "/api/snippets/export") &&
        req.method === "GET"
      )
        return json(res, 200, { snippets });
      if (u.pathname === "/api/snippets/import" && req.method === "POST") {
        for (const item of data.snippets)
          snippets.push({ ...item, id: "n" + (snippets.length + 1) });
        return json(res, 200, { snippets });
      }
      if (u.pathname === "/api/snippets" && req.method === "POST") {
        const s = { ...data, id: "n" + (snippets.length + 1) };
        snippets.push(s);
        return json(res, 200, s);
      }
      if (u.pathname === "/api/fs/list") {
        const gate = nextListGate;
        nextListGate = null;
        if (gate) await gate;
        return json(res, 200, {
          path: data.path,
          entries: [
            {
              name: "readme.txt",
              is_dir: false,
              size: 27,
              mode: "0644",
              mtime: "2026-12-04T08:00:00Z",
            },
            {
              name: "bin",
              is_dir: true,
              size: 0,
              mode: "0755",
              mtime: "2026-12-04T08:00:00Z",
            },
            {
              name: ".secret",
              is_dir: false,
              size: 7,
              mode: "0600",
              mtime: "2026-12-04T08:00:00Z",
            },
          ],
        });
      }
      if (u.pathname === "/api/fs/read")
        return json(res, 200, {
          text: "\ufeffhello\r\nworld\r\n",
          version: "v1",
          size: 17,
          truncated: false,
        });
      if (u.pathname === "/api/fs/write") {
        lastWrite = data;
        return json(res, 200, { version: "v2" });
      }
      if (u.pathname === "/api/fs/transfer" && data.action === "upload") {
        expectedUploadDigest = data.sha256;
        return json(res, 200, {
          url: "/api/data/upload",
          ticket_id: "transfer1",
          offset: 0,
          method: "PUT",
        });
      }
      if (u.pathname === "/api/fs/transfer" && data.action === "download")
        return json(res, 200, { url: "/api/data/download?token=temporary" });
      if (u.pathname === "/api/fs/manage" || u.pathname === "/api/fs/transfer")
        return json(res, 200, { state: "queued", id: "transfer2" });
      if (u.pathname === "/api/jobs")
        return json(res, 200, {
          jobs: [
            {
              id: "j1",
              command: "go build ./...",
              state: "succeeded",
              source: "mcp:client",
              started_at: "2026-12-04T08:00:00Z",
              duration_ms: 1234,
            },
          ],
        });
      if (u.pathname === "/api/transfers")
        return json(res, 200, { transfers: [] });
      if (u.pathname === "/api/tunnels") return json(res, 200, { tunnels: [] });
      if (u.pathname === "/api/mcp/info") return json(res, 200, { tools: [] });
      if (u.pathname === "/api/jobs/j1")
        return json(res, 200, {
          state: "succeeded",
          text: "compile\ncomplete\n",
          next_cursor: 17,
          exit_code: 0,
        });
      if (u.pathname === "/api/oauth/clients")
        return json(res, 200, {
          clients: [
            {
              id: "client1",
              name: "Codex",
              approved: true,
              scopes: ["exec", "shell"],
              hosts: ["h1"],
              redirect_uris: ["http://127.0.0.1/callback"],
            },
          ],
        });
      if (u.pathname === "/api/audit")
        return json(res, 200, {
          events: [
            {
              time: "2026-12-04T08:00:00Z",
              actor: "client1",
              action: "exec",
              host_id: "h1",
              result: "succeeded",
            },
          ],
        });
      if (u.pathname === "/api/metrics")
        return json(res, 200, {
          rss_bytes: 25000000,
          pss_bytes: 20000000,
          goroutines: 20,
        });
      if (u.pathname === "/api/auth-challenges")
        return json(res, 200, { challenges: [] });
      return json(res, 404, {
        error: { code: "NOT_FOUND", message: "Mock route not implemented" },
      });
    }
    const name = u.pathname === "/" ? "index.html" : u.pathname.slice(1);
    const file = resolve(root, name);
    if (!file.startsWith(root + "/")) {
      res.writeHead(403);
      res.end();
      return;
    }
    const types = {
      ".html": "text/html",
      ".js": "text/javascript",
      ".css": "text/css",
      ".svg": "image/svg+xml",
      ".woff2": "font/woff2",
      ".png": "image/png",
      ".webmanifest": "application/manifest+json",
    };
    res.writeHead(200, {
      "content-type": types[extname(file)] || "application/octet-stream",
      "content-security-policy":
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; worker-src 'self'; img-src 'self' data:; object-src 'none'",
      "cache-control": "no-store",
    });
    res.end(await readFile(file));
  } catch (error) {
    if (!res.headersSent) res.writeHead(500);
    res.end(String(error));
  }
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
let executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE;
try {
  if (!executablePath && (await stat("/usr/lib/chromium/chromium")))
    executablePath = "/usr/lib/chromium/chromium";
} catch {}
const browser = await chromium.launch({
  headless: true,
  executablePath,
  args: ["--no-sandbox"],
});
const context = await browser.newContext({
  viewport: { width: 1440, height: 1000 },
  deviceScaleFactor: 1,
});
const page = await context.newPage();
page.setDefaultTimeout(10000);
const pageErrors = [];
const external = [];
page.on("pageerror", (e) => pageErrors.push(e.message));
page.on("request", (r) => {
  if (!r.url().startsWith(base) && !r.url().startsWith("blob:"))
    external.push(r.url());
});
await page.routeWebSocket("**/api/sessions/*/ws*", (socket) => {
  const data = Buffer.from("test@host:~$ 中文正常\r\n");
  const index = data.indexOf(Buffer.from("中")) + 1;
  socket.send(
    JSON.stringify({
      type: "output",
      data_base64: data.subarray(0, index).toString("base64"),
      cursor: index,
    }),
  );
  socket.send(
    JSON.stringify({
      type: "output",
      data_base64: data.subarray(index).toString("base64"),
      cursor: data.length,
    }),
  );
  socket.onMessage((message) => {
    const frame = JSON.parse(String(message));
    if (frame.type === "input") {
      wsInput.push(frame.data);
      socket.send(
        JSON.stringify({
          type: "output",
          data: frame.data,
          cursor: 200 + wsInput.length,
        }),
      );
    } else if (frame.type === "control") {
      wsControls.push(frame.action);
      if (frame.action === "close") {
        const id = new URL(socket.url()).pathname.split("/").at(-2);
        const session = sessions.find((s) => s.id === id);
        if (session) session.state = "closed";
        socket.send(JSON.stringify({ type: "status", session: { state: "closed" }, writable: false }));
        return;
      }
      socket.send(
        JSON.stringify({
          type: "status",
          writable: frame.action === "takeover",
          session: { state: "connected" },
          writer_id: "unique-test-writer",
        }),
      );
    }
  });
});
async function run(name, fn) {
  try {
    await fn();
    passed.push({ name, status: "PASS" });
    console.log("PASS " + name);
  } catch (e) {
    failures.push({ name, status: "FAIL", error: e.message });
    console.error("FAIL " + name + " " + e.message);
    await page
      .evaluate(() =>
        document.querySelectorAll("dialog[open]").forEach((d) => d.close()),
      )
      .catch(() => {});
  }
}
try {
  await run(
    "Login gate renders without fetching host credentials",
    async () => {
      await page.goto(base);
      await page.getByRole("button", { name: "登录", exact: true }).waitFor();
      assert.equal(
        calls.some((c) => c.path === "/api/hosts"),
        false,
      );
    },
  );
  await run("Login and load authenticated workspace", async () => {
    await page.locator("input[name=password]").fill("temporary-test-password");
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await page.locator(".host-card").first().waitFor();
    assert.equal(await page.locator(".host-card").count(), 2);
  });
  await run("Host names use text nodes and cannot inject HTML", async () => {
    assert.equal(await page.locator(".host-list img").count(), 0);
    assert.ok(
      (await page.locator(".host-list").textContent()).includes(
        "<img src=x onerror=alert(1)>",
      ),
    );
  });
  await run(
    "Host search and grouping filter without network polling",
    async () => {
      await page.locator("#global-search").fill("Lab");
      assert.equal(await page.locator(".host-card").count(), 1);
      await page.locator("#global-search").fill("");
    },
  );
  await run("A newly opened SSH terminal takes control once without sending input", async () => {
    await page.locator(".host-name").first().click();
    await page.locator(".terminal-pane").waitFor();
    await page.getByRole("button", { name: "释放控制", exact: true }).waitFor();
    assert.equal(wsControls.filter(action => action === "takeover").length, 1);
    assert.equal(wsInput.length, 0);
    await page.getByRole("button", { name: "释放控制", exact: true }).click();
    await page.getByRole("button", { name: "接管输入", exact: true }).waitFor();
  });
  await run(
    "Explicit WebSocket takeover enables only the active writer",
    async () => {
      await page.getByRole("button", { name: "接管输入", exact: true }).click();
      await page
        .getByRole("button", { name: "释放控制", exact: true })
        .waitFor();
      await page.locator(".xterm-helper-textarea").press("x");
      await page.waitForTimeout(100);
      assert.ok(wsInput.includes("x"));
      assert.ok(wsControls.includes("takeover"));
      assert.equal(
        calls.some((c) => c.data?.action === "takeover"),
        false,
      );
    },
  );
  await run("Other clients' sessions are shown above the workspace without opening terminals", async () => {
    sessions.push(
      { id: "s2", host_id: "h2", name: "Remote session", state: "connected" },
      { id: "s3", host_id: "h2", name: "Ended session", state: "exited" },
    );
    await page.locator('.terminal-tabs [data-id="s2"]').waitFor();
    assert.equal(await page.locator('.terminal-tabs [data-id="s3"]').count(), 0);
    assert.equal(await page.locator(".terminal-pane").count(), 1);
  });
  await run("Cancel leaves the session alive; confirming × closes an unopened session", async () => {
    const tab = page.locator('.terminal-tabs [data-id="s2"]');
    const close = tab.getByRole("button", { name: "结束远端 Shell", exact: true });
    await close.click();
    await page.locator("dialog").getByRole("button", { name: "取消", exact: true }).click();
    assert.equal(calls.filter((c) => c.data?.action === "close").length, 0);
    await close.click();
    await page.locator("dialog").getByRole("button", { name: "结束远端 Shell", exact: true }).click();
    await tab.waitFor({ state: "detached" });
    assert.equal(sessions.find((s) => s.id === "s2").state, "closed");
    assert.equal(await page.locator('.terminal-tabs [data-id="s1"].active').count(), 1);
  });
  await run("Desktop terminal screenshot", async () => {
    await page.screenshot({
      path: resolve(out, "desktop.png"),
      animations: "disabled",
    });
  });
  await run("× ends the session with the active WebSocket lease", async () => {
    const tab = page.locator('.terminal-tabs [data-id="s1"]');
    await tab.locator(".tab-close").click();
    await page.locator("dialog").getByRole("button", { name: "结束远端 Shell", exact: true }).click();
    await tab.waitFor({ state: "detached" });
    assert.equal(sessions.find((s) => s.id === "s1").state, "closed");
    assert.ok(wsControls.includes("close"));
  });
  await run("Session cards hide terminal states but retain recoverable shells", async () => {
    const count = sessions.length;
    sessions.push(
      { id: "lost1", state: "lost" },
      { id: "failed1", status: "failed" },
      { id: "lost2", status: "lost" },
    );
    const nav = page.locator(".nav-button[data-page=sessions]");
    const view = page.locator(".page[data-page=sessions]");
    try {
      await nav.click();
      await view.locator(".empty-small").waitFor();
      assert.equal(await view.locator(".session-card").count(), 0);
      sessions.push(
        { id: "live", state: "connected" },
        { id: "resume", state: "recoverable", tmux: true },
        { id: "uncertain", state: "unknown" },
      );
      await view.getByRole("button", { name: "刷新", exact: true }).click();
      await view.locator(".session-card").first().waitFor();
      assert.deepEqual(await view.locator(".session-card code").allTextContents(),
        ["live", "resume", "uncertain"]);
    } finally {
      sessions.splice(count);
    }
  });
  await run("Dual SFTP panes and hidden-file toggle", async () => {
    await page.locator(".nav-button[data-page=files]").click();
    await page.locator(".file-head select").first().selectOption("h1");
    await page
      .locator(".file-table")
      .first()
      .getByRole("button", { name: "readme.txt", exact: true })
      .waitFor();
    assert.equal(
      await page
        .locator(".file-table")
        .first()
        .getByRole("button", { name: ".secret", exact: true })
        .count(),
      0,
    );
    await page.locator(".file-filter").first().getByRole("checkbox").check();
    await page
      .locator(".file-table")
      .first()
      .getByRole("button", { name: ".secret", exact: true })
      .waitFor();
  });
  await run(
    "Late directory response preserves an in-progress path edit",
    async () => {
      let release;
      nextListGate = new Promise((r) => {
        release = r;
      });
      const requested = page.waitForRequest((r) =>
        r.url().endsWith("/api/fs/list"),
      );
      await page.locator(".file-head button").first().click();
      await requested;
      const path = page.locator(".path-bar input").first();
      await path.fill("/typed-before-response");
      release();
      await page.waitForFunction(
        () => !document.querySelector(".file-head button").disabled,
      );
      assert.equal(await path.inputValue(), "/typed-before-response");
      await path.fill("/");
      await path.press("Enter");
    },
  );
  await run(
    "CodeMirror retains EOL/BOM and remote version on save",
    async () => {
      await page
        .locator(".file-table")
        .first()
        .getByRole("button", { name: "readme.txt", exact: true })
        .click();
      await page.locator(".cm-content").click();
      await page.keyboard.press("Control+End");
      await page.keyboard.type("changed");
      await page.locator(".remote-editor__button--save").click();
      await page.waitForTimeout(100);
      assert.equal(lastWrite.expected_version, "v1");
      assert.ok(lastWrite.text.startsWith("\ufeff"));
      assert.ok(lastWrite.text.includes("\r\n"));
      assert.ok(lastWrite.text.endsWith("changed"));
      await page.locator(".remote-editor__close").click();
    },
  );
  await run("Worker hashes and streams bounded binary upload", async () => {
    const data = Buffer.alloc(1024 * 1024 + 17);
    for (let i = 0; i < data.length; i++) data[i] = i % 251;
    await page.locator(".file-pane input[type=file]").first().setInputFiles({
      name: "binary.bin",
      mimeType: "application/octet-stream",
      buffer: data,
    });
    await page.waitForFunction(
      () =>
        document
          .querySelector(".transfer-row")
          ?.textContent.includes("SHA-256") &&
        document.querySelector(".transfer-row")?.textContent.includes("成功"),
      {},
      { timeout: 20000 },
    );
    assert.equal(uploadedBytes, data.length);
    assert.equal(uploadDigest, createHash("sha256").update(data).digest("hex"));
    assert.equal(expectedUploadDigest, uploadDigest);
  });
  await run("Job logs use actual API exit code", async () => {
    await page.locator(".nav-button[data-page=jobs]").click();
    await page.getByRole("button", { name: "日志", exact: true }).click();
    await page.locator(".log-output").waitFor();
    await page.waitForFunction(() =>
      document.querySelector(".job-summary")?.textContent.includes("exit=0"),
    );
    assert.ok(
      (await page.locator(".job-summary").textContent()).includes("exit=0"),
    );
    await page
      .locator(".dialog-footer")
      .getByRole("button", { name: "关闭", exact: true })
      .click();
  });
  await run("MCP client scopes and resource endpoint visible", async () => {
    await page.locator(".nav-button[data-page=mcp]").click();
    await page.locator(".client-card").waitFor();
    assert.ok((await page.locator(".endpoint").textContent()).endsWith("/mcp"));
    assert.ok(
      (await page.locator(".client-card").textContent()).includes("exec"),
    );
  });
  await run("MCP shows host names and expands IDs and scopes on demand", async () => {
    const card = page.locator(".client-card");
    assert.equal(await card.locator("code").isVisible(), false);
    assert.ok((await card.innerText()).includes(hosts[0].name));
    await card.locator("summary").click();
    assert.equal(await card.locator("code").innerText(), "client1");
    assert.deepEqual(await card.locator(".scope-list .tag").allTextContents(), ["exec", "shell"]);
    await card.locator("summary").click();
  });
  await run("MCP hides revoked clients, keeps pending clients and clears stale cards", async () => {
    const endpoint = "**/api/oauth/clients";
    const clients = [
      { id: "old", revoked: true, approved: true },
      { id: "valid", approved: true },
      { id: "pending", approved: false },
    ];
    await page.route(endpoint, (r) => r.fulfill({ json: { clients } }));
    const view = page.locator(".page[data-page=mcp]");
    const refresh = view.getByRole("button", { name: "刷新", exact: true });
    try {
      await refresh.click();
      await view.getByRole("heading", { name: "valid", exact: true }).waitFor();
      assert.deepEqual(await view.locator(".client-card code").allTextContents(),
        ["valid", "pending"]);
      clients.splice(1);
      await refresh.click();
      await view.locator(".client-grid .empty-small").waitFor();
      assert.equal(await view.locator(".client-card").count(), 0);
    } finally {
      await page.unroute(endpoint);
    }
  });
  await run("PWA cache excludes credentials and dynamic state", async () => {
    await page.evaluate(async () => {
      await navigator.serviceWorker.ready;
    });
    const cached = await page.evaluate(async () => {
      const names = await caches.keys();
      return (
        await Promise.all(
          names.map(async (n) =>
            (await (await caches.open(n)).keys()).map(
              (r) => new URL(r.url).pathname,
            ),
          ),
        )
      ).flat();
    });
    assert.ok(cached.length > 0);
    assert.equal(
      cached.some(
        (p) =>
          p.startsWith("/api") ||
          p === "/" ||
          p === "/index.html" ||
          p.startsWith("/mcp"),
      ),
      false,
    );
    const storage = await page.evaluate(() => ({ ...localStorage }));
    assert.equal(
      Object.values(storage).some(
        (v) => v.includes("temporary-test-password") || v.includes("test-csrf"),
      ),
      false,
    );
  });
  await run("Theme change and English language preference", async () => {
    await page.locator(".nav-button[data-page=settings]").click();
    const settings = page.locator(".page[data-page=settings]");
    assert.doesNotMatch(await settings.innerText(), /CloudSSH|ChatGPT|Apache/i);
    assert.equal(await settings.locator("textarea").isVisible(), false);
    await settings.locator("summary").click();
    assert.equal(await settings.locator("textarea").isVisible(), true);
    const selects = page.locator(".settings-grid select");
    await selects.nth(1).selectOption("light");
    assert.equal(
      await page.locator("html").getAttribute("data-effective-theme"),
      "light",
    );
    await selects.first().selectOption("en");
    await page
      .getByRole("heading", { name: "Settings", exact: true })
      .waitFor();
  });
  await run("No external CDN requests and no browser exceptions", async () => {
    assert.deepEqual(external, []);
    assert.deepEqual(pageErrors, []);
  });
  await run(
    "iPhone-sized quick connect has no idle keyboard or horizontal overflow",
    async () => {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.locator(".topbar .mobile-only").click();
      await page.locator(".nav-button[data-page=workspace]").click();
      await page.locator(".terminal-empty").waitFor();
      assert.equal(await page.locator(".mobile-keys").isVisible(), false);
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= window.innerWidth,
        ),
      );
      await page.screenshot({
        path: resolve(out, "mobile.png"),
        animations: "disabled",
      });
    },
  );
  await run("Mobile shows existing sessions above the terminal", async () => {
    sessions.push({ id: "s4", host_id: "h1", name: "Mobile working shell", state: "connected" });
    // A phone returning to the foreground refreshes immediately, even during polling backoff.
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    const tab = page.locator('.terminal-tabs [data-id="s4"]');
    await tab.getByRole("button", { name: "Mobile working shell" }).waitFor();
    await tab.getByRole("button", { name: "Mobile working shell" }).click();
    await page.locator('.terminal-pane[data-session="s4"]').waitFor();
      await page.locator(".mobile-keys").waitFor();
      assert.ok(
        await page
          .getByRole("button", { name: "CTRL", exact: true })
          .isVisible(),
      );
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    assert.equal(await page.locator(".terminal-pane").count(), 1);
  });
} finally {
  const report = {
    environment: {
      browser: await browser.version(),
      viewport: "desktop 1440x1000; simulated mobile 390x844",
      backend:
        "isolated mock HTTP API / intercepted WebSocket, NOT a real SSH or iPhone validation",
    },
    duration_ms: Date.now() - started,
    passed: passed.length,
    failed: failures.length,
    tests: [...passed, ...failures],
    browser_errors: pageErrors,
  };
  await writeFile(
    resolve(out, "browser-report.json"),
    JSON.stringify(report, null, 2),
  );
  await browser.close();
  await new Promise((r) => server.close(r));
}
if (failures.length) process.exitCode = 1;
