/* Real native-server + real loopback SSH/SFTP browser integration.
 * No mocked HTTP, WebSocket or SSH responses. All credentials/hosts are ephemeral.
 * The target fixture executes commands as the invoking test user in a temporary
 * directory; it is a loopback fixture, not an OS container sandbox.
 * Required env: CLOUDSSH_BINARY, CLOUDSSH_TEST_SSH_BINARY.
 * Optional: PLAYWRIGHT_CHROMIUM_EXECUTABLE.
 */
import { spawn, execFileSync } from "node:child_process";
import {
  mkdtemp,
  mkdir,
  writeFile,
  readFile,
  rm,
  stat,
} from "node:fs/promises";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { createServer, createConnection } from "node:net";
import { randomBytes, createHash } from "node:crypto";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const binary = resolve(
  process.env.CLOUDSSH_BINARY || "../bin/linux-amd64/cloudssh",
);
const fixtureBinary = resolve(
  process.env.CLOUDSSH_TEST_SSH_BINARY || "../../test-ssh",
);
await stat(binary);
await stat(fixtureBinary);
const temp = await mkdtemp(join(tmpdir(), "cloudssh-browser-real-"));
const remote = join(temp, "remote");
await mkdir(remote, { mode: 0o700 });
await mkdir(join(remote, "subdir"), { mode: 0o700 });
const results = resolve("tests/results");
await mkdir(results, { recursive: true });
const password = randomBytes(24).toString("base64url");
const passwordFile = join(temp, "password");
await writeFile(passwordFile, password, { mode: 0o600 });
const token = randomBytes(10).toString("hex");
const fixture = spawn(fixtureBinary, ["-root", remote], {
  stdio: ["ignore", "pipe", "pipe"],
});
const target = await new Promise((resolve, reject) => {
  let text = "";
  const timer = setTimeout(
    () => reject(new Error("SSH fixture startup timeout")),
    15000,
  );
  fixture.once("error", reject);
  fixture.stdout.on("data", (chunk) => {
    text += chunk;
    if (text.includes("\n")) {
      clearTimeout(timer);
      try {
        resolve(JSON.parse(text.slice(0, text.indexOf("\n"))));
      } catch (e) {
        reject(e);
      }
    }
  });
  fixture.once("exit", (code) => {
    if (!text) reject(new Error(`fixture exited ${code}`));
  });
});
const port = await new Promise((resolve) => {
  const s = createServer();
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close(() => resolve(p));
  });
});
const base = `http://127.0.0.1:${port}`;
const configPath = join(temp, "config.json");
await writeFile(
  configPath,
  JSON.stringify({
    listen: `127.0.0.1:${port}`,
    public_url: base,
    data_dir: join(temp, "data"),
    master_key: join(temp, "secrets", "master.key"),
    allow_insecure_loopback: true,
    trusted_proxies: [],
    max_sessions: 8,
    max_jobs: 4,
    max_transfers: 1,
    history_enabled: true,
    audit_enabled: true,
  }),
  { mode: 0o600 },
);
execFileSync(
  binary,
  ["init", "-config", configPath, "-password-file", passwordFile],
  { stdio: ["ignore", "pipe", "pipe"] },
);
const server = spawn(binary, ["serve", "-config", configPath], {
  stdio: ["ignore", "pipe", "pipe"],
});
let serverLog = "";
server.stderr.on("data", (c) => {
  serverLog += c;
});
async function until(fn, timeout = 15000) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (e) {
      last = e;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw last || new Error("Condition timeout");
}
await until(async () => {
  const r = await fetch(base + "/api/auth/status");
  return r.ok;
});
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
  args: ["--no-sandbox"],
});
const context = await browser.newContext({
  viewport: { width: 1440, height: 1000 },
  acceptDownloads: true,
});
const page = await context.newPage();
page.setDefaultTimeout(15000);
const browserErrors = [];
page.on("pageerror", (e) => browserErrors.push(e.message));
const tests = [];
const start = Date.now();
let hostID = "";
let sessionID = "";
let jobID = "";
let fileDirectoryConfirmed = false;
async function run(name, fn) {
  try {
    await fn();
    tests.push({ name, status: "PASS" });
    console.log("PASS " + name);
  } catch (e) {
    tests.push({ name, status: "FAIL", error: e.message });
    console.error("FAIL " + name + " " + e.message);
    await page
      .evaluate(() =>
        document.querySelectorAll("dialog[open]").forEach((d) => d.close()),
      )
      .catch(() => {});
  }
}
async function api(path, data, method) {
  return page.evaluate(
    async ({ path, data, method }) => {
      const me = await (
        await fetch("/api/auth/me", { cache: "no-store" })
      ).json();
      const r = await fetch(path, {
        method: method || (data === undefined ? "GET" : "POST"),
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": me.csrf_token,
        },
        body: data === undefined ? undefined : JSON.stringify(data),
      });
      const body = await r.json();
      if (!r.ok) throw new Error(JSON.stringify(body));
      return body;
    },
    { path, data, method },
  );
}
async function shell(command) {
  const area = page.locator(".xterm-helper-textarea");
  await area.focus();
  await page.keyboard.insertText(command);
  await page.keyboard.press("Enter");
}
try {
  await run(
    "Native administrator login with real Argon2id backend",
    async () => {
      await page.goto(base);
      assert.equal(await page.title(), "登录 · GoSSH");
      assert.equal(await page.locator(".login-story h1").textContent(), "GoSSH");
      const manifest = await (await page.request.get(base + "/manifest.webmanifest")).json();
      assert.equal(manifest.name, "GoSSH 远程终端");
      assert.equal(manifest.short_name, "GoSSH");
      const oauth = await (await page.request.get(base + "/.well-known/oauth-protected-resource/mcp")).json();
      assert.equal(oauth.resource_name, "GoSSH");
      await page.locator("input[name=password]").fill(password);
      await page.getByRole("button", { name: "登录", exact: true }).click();
      await page.locator(".app-layout").waitFor();
      assert.match(await page.locator(".brand").textContent(), /GoSSH/);
      assert.equal((await api("/api/auth/me")).authenticated, true);
    },
  );
  await run("Create encrypted SSH host from the real host form", async () => {
    await page.locator(".sidebar-heading button").click();
    const d = page.locator(".dialog");
    await d.getByLabel("名称", { exact: true }).fill("Loopback UI test");
    await d.getByLabel("主机地址", { exact: true }).fill(target.address);
    await d.getByLabel("SSH 用户名", { exact: true }).fill(target.username);
    await d.getByLabel("端口", { exact: true }).fill(String(target.port));
    await d.getByLabel("密码", { exact: true }).fill(target.password);
    await d.getByRole("button", { name: "保存", exact: true }).click();
    await page.locator(".host-name").waitFor();
    const h = (await api("/api/hosts")).hosts[0];
    hostID = h.id;
    assert.ok(h.has_credential);
    assert.equal(h.auth, undefined);
    assert.equal(h.encrypted_credentials, undefined);
  });
  await run("Web administrator views only the requested password and saves without replacing it",async () => {
    const view = page.locator("dialog[open] .stored-credential");
    const edit = page.locator(".host-actions").getByRole("button",{name:"编辑",exact:true});
    const btn = name => page.locator('dialog[open]').getByRole("button",{name,exact:true});
    await edit.click();
    assert.equal(await view.isVisible(),false);
    await btn("显示已保存密码").click();
    await view.waitFor();
    assert.ok(await view.evaluate((n, expected) => n.readOnly && n.value === expected &&
      !n.form && !n.closest('form') && !n.spellcheck && ![localStorage, sessionStorage].some(store => Object.values(store).some(v => v.includes(expected))),target.password));
    assert.equal(await page.locator("dialog[open] form input[type=password]").first().inputValue(),"");
    await btn("隐藏明文").click();
    assert.equal(await view.inputValue(),"");
    assert.equal(await view.isVisible(),false);
    await btn("显示已保存私钥").click();
    await page.getByText("未保存这类凭据",{exact:true}).waitFor();
    assert.equal(await view.inputValue(),"");
    await btn("显示已保存密码").click();
    await view.waitFor();
    await page.locator("dialog[open]").getByLabel("备注", {exact:true}).fill("Updated during credential test");
    const patch = page.waitForRequest(req=>req.method()==="PATCH" && req.url().endsWith("/api/hosts/"+hostID));
    await btn("保存").click();
    const payload=(await patch).postDataJSON();
    assert.equal(payload.notes,"Updated during credential test");
    assert.ok(!("auth" in payload) && !JSON.stringify(payload).includes(target.password));
    await view.waitFor({state:"detached"});
    await edit.click();
    await btn("显示已保存密码").click();
    await view.waitFor();
    assert.ok((await view.inputValue())===target.password);
    await btn("取消").click();
  });
  await run("Saved multiline private key stays separate from the key passphrase and editable fields",async () => {
    const mockKey="synthetic-key-"+randomBytes(18).toString("hex")+"\nline-two\n";
    const mockPhrase=randomBytes(20).toString("hex");
    const h = await api("/api/hosts", {name:"Credential-only fixture",address:"127.0.0.1",port:target.port,
      user:target.username,auth:{type:"private_key",private_key:mockKey,passphrase:mockPhrase}});
    try {
      await page.reload();
      const card=page.locator('.host-card',{hasText:"Credential-only fixture"});
      await card.getByRole("button",{name:"编辑",exact:true}).click();
      const dialog=page.locator('dialog[open]');
      const view=dialog.locator('.stored-credential');
      assert.equal(await dialog.locator('form select').inputValue(),"key");
      await dialog.getByRole("button",{name:"显示已保存私钥",exact:true}).click();
      await view.waitFor();
      assert.ok((await view.inputValue())===mockKey);
      assert.ok(await dialog.evaluate((el,passphrase)=>
        [...el.querySelectorAll("form input, form textarea")].every(n=>!n.value.includes(passphrase)) &&
        !el.innerText.includes(passphrase) && el.querySelector('form textarea.code-input').value==="",
        mockPhrase));
      const patch=page.waitForRequest(req=>req.method()==="PATCH" && req.url().endsWith("/api/hosts/"+h.id));
      await dialog.getByRole("button",{name:"保存",exact:true}).click();
      assert.ok(!("auth" in (await patch).postDataJSON()));
      await dialog.waitFor({state:"detached"});
      await card.getByRole("button",{name:"编辑",exact:true}).click();
      await dialog.getByRole("button",{name:"显示已保存私钥",exact:true}).click();
      await view.waitFor();
      assert.ok((await view.inputValue())===mockKey);
      await dialog.getByRole("button",{name:"取消",exact:true}).click();
      await dialog.waitFor({state:"detached"});
    } finally {
      await api("/api/hosts/"+h.id,{},"DELETE");
      await page.reload();
      await page.locator(".host-name").waitFor();
    }
  });
  await run(
    "SSH host fingerprint is verified and explicitly trusted in UI",
    async () => {
      await page
        .locator(".host-actions")
        .getByRole("button", { name: "⋯", exact: true })
        .click();
      await page
        .getByRole("button", { name: "检查主机指纹", exact: true })
        .click();
      await page.locator(".fingerprint").waitFor();
      assert.equal(
        await page.locator(".fingerprint").textContent(),
        target.fingerprint,
      );
      await page
        .getByRole("button", { name: "信任此指纹", exact: true })
        .click();
      await until(
        async () =>
          (await api("/api/hosts")).hosts[0]?.fingerprint ===
          target.fingerprint,
      );
    },
  );
  await run(
    "Real SSH PTY takes control automatically on explicit open",
    async () => {
      await page.locator(".host-name").click();
      await page.locator(".terminal-pane").waitFor();
      await page
        .getByRole("button", { name: "释放控制", exact: true })
        .waitFor();
      const s = (await api("/api/sessions")).sessions[0];
      sessionID = s.session_id || s.id;
      assert.equal(s.state, "connected");
      assert.ok(s.owner.includes(":ws:"));
    },
  );
  await run(
    "PTY command preserves cwd and export on actual target",
    async () => {
      await shell(
        `export CLOUDSSH_UI_TOKEN=${token}; cd '${remote}/subdir'; printf '%s\n' "$CLOUDSSH_UI_TOKEN" > initial-marker`,
      );
      await until(
        async () =>
          (
            await readFile(join(remote, "subdir", "initial-marker"), "utf8")
          ).trim() === token,
      );
    },
  );
  await run(
    "Browser refresh rejoins same SSH shell with cwd/export intact",
    async () => {
      await page.reload();
      await page.locator(".nav-button[data-page=sessions]").click();
      await page.getByRole("button", { name: "查看", exact: true }).click();
      await page.getByRole("button", { name: "接管输入", exact: true }).click();
      await page
        .getByRole("button", { name: "释放控制", exact: true })
        .waitFor();
      await shell(`printf '%s\n' "$CLOUDSSH_UI_TOKEN" > resumed-marker`);
      await until(
        async () =>
          (
            await readFile(join(remote, "subdir", "resumed-marker"), "utf8")
          ).trim() === token,
      );
      const s = (await api("/api/sessions")).sessions;
      assert.equal(s.length, 1);
      assert.equal(s[0].session_id || s[0].id, sessionID);
    },
  );
  await run(
    "Second WebSocket writer takes control and first writer is denied",
    async () => {
      const second = await context.newPage();
      second.setDefaultTimeout(15000);
      await second.goto(base);
      await second.locator(".nav-button[data-page=sessions]").click();
      await second.getByRole("button", { name: "查看", exact: true }).click();
      await second
        .getByRole("button", { name: "接管输入", exact: true })
        .click();
      await second
        .getByRole("button", { name: "释放控制", exact: true })
        .waitFor();
      await shell(`printf BAD > '${remote}/forbidden-marker'`);
      await new Promise((r) => setTimeout(r, 250));
      assert.equal(
        await stat(join(remote, "forbidden-marker")).then(
          () => true,
          () => false,
        ),
        false,
      );
      await second.close();
      await page
        .getByRole("button", { name: "接管输入", exact: true })
        .waitFor();
      await page.getByRole("button", { name: "接管输入", exact: true }).click();
      await page
        .getByRole("button", { name: "释放控制", exact: true })
        .waitFor();
    },
  );
  await run("Real SFTP listing and hidden-file visibility", async () => {
    await writeFile(join(remote, "readme.txt"), "\ufeffhello\r\nworld\r\n", {
      mode: 0o640,
    });
    await writeFile(join(remote, ".hidden-test"), "secret", { mode: 0o600 });
    await page.locator(".nav-button[data-page=files]").click();
    await page.locator(".file-head select").first().selectOption(hostID);
    const p = page.locator(".path-bar input").first();
    await p.fill(remote);
    await p.press("Enter");
    await page
      .locator(".file-table")
      .first()
      .getByRole("button", { name: "readme.txt", exact: true })
      .waitFor();
    await page.locator(".file-filter").first().getByRole("checkbox").check();
    await page
      .locator(".file-table")
      .first()
      .getByRole("button", { name: ".hidden-test", exact: true })
      .waitFor();
    assert.equal(await p.inputValue(), remote);
    fileDirectoryConfirmed = true;
  });
  await run(
    "Real CodeMirror save retains BOM, CRLF and file mode",
    async () => {
      await page
        .locator(".file-table")
        .first()
        .getByRole("button", { name: "readme.txt", exact: true })
        .click();
      await page.locator(".cm-content").click();
      await page.keyboard.press("Control+End");
      await page.keyboard.type("saved-by-ui");
      await page.locator(".remote-editor__button--save").click();
      await until(async () =>
        (await readFile(join(remote, "readme.txt"), "utf8")).endsWith(
          "saved-by-ui",
        ),
      );
      const bytes = await readFile(join(remote, "readme.txt"));
      assert.deepEqual([...bytes.subarray(0, 3)], [239, 187, 191]);
      assert.ok(bytes.toString().includes("\r\n"));
      assert.equal(
        (await stat(join(remote, "readme.txt"))).mode & 0o777,
        0o640,
      );
      await page.locator(".remote-editor__close").click();
    },
  );
  await run("Remote editor version conflict prevents overwrite", async () => {
    await page
      .locator(".file-table")
      .first()
      .getByRole("button", { name: "readme.txt", exact: true })
      .click();
    await page.locator(".cm-content").waitFor();
    await writeFile(join(remote, "readme.txt"), "external-change\n");
    await page.locator(".cm-content").click();
    await page.keyboard.press("Control+End");
    await page.keyboard.type("should-not-overwrite");
    const saving = page.waitForResponse(
      (r) =>
        r.url().endsWith("/api/fs/write") && r.request().method() === "POST",
    );
    await page.locator(".remote-editor__button--save").click();
    const response = await saving;
    assert.equal(response.status(), 409);
    assert.equal((await response.json()).error.code, "CONFLICT");
    assert.equal(
      await readFile(join(remote, "readme.txt"), "utf8"),
      "external-change\n",
    );
    await page.locator(".remote-editor__close").click();
    await page.getByRole("button", { name: "放弃修改", exact: true }).click();
  });
  await run(
    "8 MiB binary upload through worker hash, binary data channel and SFTP commit",
    async () => {
      assert.ok(
        fileDirectoryConfirmed,
        "Remote test directory must be confirmed before uploading",
      );
      assert.equal(
        await page.locator(".path-bar input").first().inputValue(),
        remote,
      );
      const content = Buffer.alloc(8 * 1024 * 1024 + 17);
      for (let i = 0; i < content.length; i++) content[i] = i % 251;
      await page.locator(".file-pane input[type=file]").first().setInputFiles({
        name: "uploaded.bin",
        mimeType: "application/octet-stream",
        buffer: content,
      });
      await page.waitForFunction(
        () =>
          document.querySelector(".transfer-row")?.textContent.includes("成功"),
        {},
        { timeout: 60000 },
      );
      const data = await readFile(join(remote, "uploaded.bin"));
      assert.equal(
        createHash("sha256").update(data).digest("hex"),
        createHash("sha256").update(content).digest("hex"),
      );
      assert.equal(data.length, content.length);
    },
  );
  await run("Browser download retrieves exact remote binary", async () => {
    const checkbox = page
      .locator(".file-table")
      .first()
      .getByRole("checkbox", { name: "uploaded.bin", exact: true });
    await checkbox.check();
    const promise = page.waitForEvent("download");
    await page
      .locator(".file-pane")
      .first()
      .getByRole("button", { name: "下载", exact: true })
      .click();
    const download = await promise;
    const data = await readFile(await download.path());
    assert.deepEqual(data, await readFile(join(remote, "uploaded.bin")));
  });
  await run(
    "Real command job has separate stdout/stderr and exit code 7",
    async () => {
      await page.locator(".nav-button[data-page=jobs]").click();
      await page.getByRole("button", { name: "后台执行", exact: true }).click();
      const d = page.locator(".dialog");
      await d
        .getByLabel("命令", { exact: true })
        .fill("printf 'real-stdout\\n'; printf 'real-stderr\\n' >&2; exit 7");
      await d.getByRole("button", { name: "执行", exact: true }).click();
      await until(async () => {
        const jobs = (await api("/api/jobs")).jobs;
        const j = jobs[0];
        if (j?.exit_code === 7) {
          jobID = j.job_id || j.id;
          return true;
        }
        return false;
      });
      await page.getByRole("button", { name: "刷新", exact: true }).click();
      await page.getByRole("button", { name: "日志", exact: true }).click();
      await page.waitForFunction(() =>
        document.querySelector(".job-summary")?.textContent.includes("exit=7"),
      );
      assert.ok(
        (await page.locator(".log-output").textContent()).includes(
          "real-stdout",
        ),
      );
      await page.locator(".dialog-body>select").selectOption("stderr");
      await page.waitForFunction(() =>
        document
          .querySelector(".log-output")
          ?.textContent.includes("real-stderr"),
      );
      await page
        .locator(".dialog-footer")
        .getByRole("button", { name: "关闭", exact: true })
        .click();
    },
  );
  await run(
    "Explicit retry uses a new command and links the original job",
    async () => {
      const row = page
        .locator(".page[data-page=jobs] tbody tr")
        .filter({ hasText: jobID });
      await row.getByRole("button", { name: "重试", exact: true }).click();
      const d = page.locator(".dialog");
      assert.equal(await d.locator("select").first().isDisabled(), true);
      assert.equal(
        await d.getByLabel("命令", { exact: true }).inputValue(),
        "",
      );
      assert.equal(
        await d.getByLabel("stdin", { exact: true }).inputValue(),
        "",
      );
      await d
        .getByLabel("命令", { exact: true })
        .fill("printf 'explicit-retry\\n'");
      const response = page.waitForResponse(
        (r) =>
          r.url() === base + "/api/exec" && r.request().method() === "POST",
      );
      await d.getByRole("button", { name: "执行", exact: true }).click();
      const result = await response;
      const request = result.request().postDataJSON();
      assert.equal(request.previous_job_id, jobID);
      assert.equal(request.host_id, hostID);
      assert.equal(result.ok(), true);
      const job = await result.json();
      await until(
        async () =>
          (await api(`/api/jobs/${job.job_id || job.id}`)).exit_code === 0,
      );
    },
  );
  await run(
    "Snippet file import and export persist command/group/description",
    async () => {
      await page.locator(".nav-button[data-page=snippets]").click();
      await page
        .locator(".page[data-page=snippets]")
        .getByRole("button", { name: "导入", exact: true })
        .click();
      const d = page.locator(".dialog");
      const data = {
        snippets: [
          {
            name: "UI imported",
            group: "checks",
            command: "printf snippet",
            description: "Local integration fixture",
          },
        ],
      };
      await d.locator("input[type=file]").setInputFiles({
        name: "snippets.json",
        mimeType: "application/json",
        buffer: Buffer.from(JSON.stringify(data)),
      });
      await until(async () =>
        (await d.locator("textarea").inputValue()).includes("UI imported"),
      );
      await d.getByRole("button", { name: "导入", exact: true }).click();
      await page
        .locator(".snippet-card")
        .filter({ hasText: "UI imported" })
        .waitFor();
      const download = page.waitForEvent("download");
      await page
        .locator(".page[data-page=snippets]")
        .getByRole("button", { name: "导出", exact: true })
        .click();
      const exported = JSON.parse(
        await readFile(await (await download).path(), "utf8"),
      );
      const item = exported.snippets.find((s) => s.name === "UI imported");
      assert.equal(item.command, data.snippets[0].command);
      assert.equal(item.description, data.snippets[0].description);
      assert.equal(item.group, "checks");
    },
  );
  await run(
    "Loopback port forwarding UI creates a real SSH tunnel and stops it",
    async () => {
      const echo = createServer((socket) =>
        socket.on("data", (data) => socket.end(data)),
      );
      await new Promise((r) => echo.listen(0, "127.0.0.1", r));
      try {
        await page.locator(".nav-button[data-page=tunnels]").click();
        await page.getByRole("button", { name: "新建", exact: true }).click();
        const d = page.locator(".dialog");
        assert.equal(
          await d.getByLabel("监听地址", { exact: true }).inputValue(),
          "127.0.0.1:0",
        );
        assert.equal(await d.getByRole("checkbox").isChecked(), false);
        await d
          .getByLabel("目标地址", { exact: true })
          .fill(`127.0.0.1:${echo.address().port}`);
        await d.getByRole("button", { name: "新建", exact: true }).click();
        await page.locator(".page[data-page=tunnels] .session-card").waitFor();
        const tunnel = (await api("/api/tunnels")).tunnels[0];
        assert.ok(tunnel.listen.startsWith("127.0.0.1:"));
        const output = await new Promise((resolve, reject) => {
          const client = createConnection(
            {
              host: "127.0.0.1",
              port: Number(tunnel.listen.split(":").at(-1)),
            },
            () => client.write("cloudssh-tunnel-check"),
          );
          let data = "";
          client.setTimeout(5000, () =>
            client.destroy(new Error("tunnel timeout")),
          );
          client.on("data", (c) => {
            data += c;
          });
          client.on("end", () => resolve(data));
          client.on("error", reject);
        });
        assert.equal(output, "cloudssh-tunnel-check");
        await page.getByRole("button", { name: "停止", exact: true }).click();
        await until(
          async () =>
            (await api("/api/tunnels")).tunnels[0].state === "stopped",
        );
      } finally {
        await new Promise((r) => echo.close(r));
      }
    },
  );
  await run(
    "Real OAuth client form persists explicit scope/host allowlist",
    async () => {
      await page.locator(".nav-button[data-page=mcp]").click();
      await page.getByRole("button", { name: "新建", exact: true }).click();
      const d = page.locator(".dialog");
      await d.getByLabel("客户端名称", { exact: true }).fill("UI test client");
      await d
        .getByLabel("回调地址（每行一个）", { exact: true })
        .fill("http://127.0.0.1:34567/callback");
      await d
        .getByRole("checkbox", { name: "hosts:read", exact: true })
        .check();
      await d
        .getByRole("checkbox", { name: "Loopback UI test", exact: true })
        .check();
      await d.getByRole("checkbox", { name: "已批准", exact: true }).check();
      await d.getByRole("button", { name: "保存", exact: true }).click();
      await page.locator(".client-card").waitFor();
      const clients = (await api("/api/oauth/clients")).clients;
      assert.deepEqual(clients[0].scopes, ["hosts:read"]);
      assert.deepEqual(clients[0].hosts, [hostID]);
    },
  );
  await run("Real audit and resource pages render server data", async () => {
    await page.locator(".nav-button[data-page=audit]").click();
    await page
      .locator(".page[data-page=audit] .data-table tbody tr")
      .first()
      .waitFor();
    await page
      .locator(".statusbar")
      .getByRole("button", { name: "进程资源", exact: true })
      .click();
    await page.locator(".properties dd").first().waitFor();
    const metrics = await api("/api/metrics");
    assert.ok(JSON.stringify(metrics).includes("rss"));
    await page
      .locator(".dialog-footer")
      .getByRole("button", { name: "关闭", exact: true })
      .click();
  });
  await run(
    "Actual backend desktop and mobile workspace screenshots",
    async () => {
      await page.locator(".nav-button[data-page=workspace]").click();
      await page.screenshot({
        path: join(results, "real-desktop.png"),
        animations: "disabled",
      });
      await page.setViewportSize({ width: 390, height: 844 });
      await page.locator(".mobile-keys").waitFor();
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      );
      await page.screenshot({
        path: join(results, "real-mobile.png"),
        animations: "disabled",
      });
    },
  );
  await run("Real SSH sessions appear at the top, and × closes an unattached PTY", async () => {
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.locator(".nav-button[data-page=workspace]").click();
    const r = await api("/api/sessions", { host_id: hostID, cols: 100, rows: 30, tmux: false });
    const id = (r.session || r).session_id || (r.session || r).id;
    assert.ok(id);
    const tab = page.locator(`.terminal-tabs [data-id="${id}"]`);
    // Idle workspaces poll every 30 s with a 5 s scheduling tick. No manual refresh.
    await tab.waitFor({ timeout: 38000 });
    assert.equal(await page.locator(`.terminal-pane[data-session="${id}"]`).count(), 0);
    await tab.locator(".tab-close").click();
    await page.locator("dialog").getByRole("button", { name: "结束远端 Shell", exact: true }).click();
    await tab.waitFor({ state: "detached" });
    const rows = (await api("/api/sessions")).sessions;
    assert.equal(rows.find(s => (s.session_id || s.id) === id).state, "closed");
    assert.equal(rows.find(s => (s.session_id || s.id) === sessionID).state, "connected");
  });
  await run("Real active WebSocket writer closes its SSH session via ×", async () => {
    const tab = page.locator(`.terminal-tabs [data-id="${sessionID}"]`);
    await tab.locator(".tab-name").click();
    const grab = page.getByRole("button", { name: "接管输入", exact: true });
    if (await grab.isVisible()) await grab.click();
    await page.getByRole("button", {name: "释放控制", exact: true}).waitFor();
    await tab.locator(".tab-close").click();
    await page.locator("dialog").getByRole("button", { name: "结束远端 Shell", exact: true }).click();
    await tab.waitFor({ state: "detached" });
    assert.equal((await api("/api/sessions")).sessions.find(s => (s.session_id || s.id) === sessionID).state, "closed");
  });
  await run("Sign out other devices keeps the current browser signed in", async () => {
    const other = await browser.newContext();
    try {
      const alternate = await other.newPage();
      await alternate.goto(base);
      await alternate.locator("input[name=password]").fill(password);
      await alternate.getByRole("button", {name:"登录",exact:true}).click();
      await alternate.locator(".app-layout").waitFor();
      const status = () => alternate.evaluate(async () => (await fetch("/api/auth/me",{cache:"no-store"})).status);
      assert.equal(await status(),200);
      await page.locator(".nav-button[data-page=settings]").click();
      const revoke = page.getByRole("button", {name:"退出其他设备",exact:true});
      await revoke.click();
      await page.locator("dialog").getByRole("button",{name:"取消",exact:true}).click();
      assert.equal(await status(),200);
      const completed = page.waitForResponse(r => r.url().endsWith("/api/auth/revoke-sessions"));
      await revoke.click();
      await page.locator("dialog").getByRole("button",{name:"退出其他设备",exact:true}).click();
      assert.equal((await completed).status(),204);
      assert.equal(await status(),401);
      assert.equal((await api("/api/auth/me")).authenticated,true);
      await page.getByRole("button",{name:"退出登录",exact:true}).click();
      await page.locator(".login-card").waitFor();
      assert.equal(await page.evaluate(async ()=>(await fetch("/api/auth/me")).status),401);
    } finally {
      await other.close();
    }
  });
  await run(
    "No browser JavaScript exceptions against native backend",
    async () => assert.deepEqual(browserErrors, []),
  );
} finally {
  const report = {
    environment: {
      binary,
      fixture:
        "Go loopback SSH/SFTP fixture with real PTY commands; isolated temporary directories and credentials",
      browser: await browser.version(),
      test_protocol:
        "HTTP on explicitly allowed loopback; production HTTPS not exercised",
      desktop: "1440x1000",
      mobile: "390x844 Chromium viewport simulation, not real iPhone",
    },
    duration_ms: Date.now() - start,
    passed: tests.filter((t) => t.status === "PASS").length,
    failed: tests.filter((t) => t.status === "FAIL").length,
    tests,
    browser_errors: browserErrors,
  };
  await writeFile(
    join(results, "real-browser-report.json"),
    JSON.stringify(report, null, 2),
  );
  await browser.close();
  server.kill("SIGTERM");
  fixture.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 300));
  await writeFile(join(results, "real-server.log"), serverLog);
  await rm(temp, { recursive: true, force: true });
}
if (tests.some((t) => t.status === "FAIL")) process.exitCode = 1;
