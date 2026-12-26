// Real GoSSH and Chromium. Everything, including both OAuth clients, stays on loopback.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { once } from "node:events";
import { chromium } from "playwright";

const binary = resolve(
  process.env.CLOUDSSH_BINARY || "../bin/linux-amd64/cloudssh",
);
const root = await mkdtemp(join(tmpdir(), "gossh-oauth-"));
const file = (name) => join(root, name);
const secret = () => randomBytes(32).toString("base64url");
const clients = [];
let gateway, browser;
async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}
try {
  const key = file("key.pem"),
    cert = file("cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=localhost",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  const calls = [];
  function callback(req, res) {
    const url = new URL(req.url, "https://localhost");
    if (url.pathname === "/return")
      calls.push({ url, method: req.method, referer: req.headers.referer });
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Cache-Control": "no-store",
    });
    res.end("client");
  }
  clients.push(
    https.createServer(
      { key: await readFile(key), cert: await readFile(cert) },
      callback,
    ),
    http.createServer(callback),
  );
  const tls =
    "https://localhost:" + (await listen(clients[0])) + "/return?existing=kept";
  const local =
    "http://127.0.0.1:" + (await listen(clients[1])) + "/return?existing=kept";
  const reservation = http.createServer();
  const bind = "127.0.0.1:" + (await listen(reservation));
  const base = "https://" + bind;
  await new Promise((done) => reservation.close(done));
  const password = secret();
  const conf = file("config.json");
  await writeFile(file("password"), password, { mode: 0o600 });
  await writeFile(
    conf,
    JSON.stringify({
      listen: bind,
      public_url: base,
      tls_cert: cert,
      tls_key: key,
      data_dir: file("data"),
      master_key: file("secrets/master.key"),
    }),
    { mode: 0o600 },
  );
  execFileSync(
    binary,
    ["init", "-config", conf, "-password-file", file("password")],
    { stdio: "pipe" },
  );
  gateway = spawn(binary, ["serve", "-config", conf], { stdio: "ignore" });
  browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
  });
  // The isolated test context is scoped to the two local self-signed test endpoints.
  const setup = await browser.newContext({ ignoreHTTPSErrors: true });
  for (let i = 0; i < 100; ++i) {
    if (gateway.exitCode !== null)
      throw new Error("GoSSH stopped during startup");
    if (
      await setup.request.get(base + "/healthz", { timeout: 400 }).then(
        (r) => r.ok(),
        () => false,
      )
    )
      break;
    await delay(50);
  }
  const registration = await setup.request.post(base + "/oauth/register", {
    data: {
      client_name: "Local reply test",
      redirect_uris: [tls, local],
      token_endpoint_auth_method: "none",
    },
  });
  assert.equal(registration.status(), 201);
  const { client_id } = await registration.json();
  const login = await setup.request.post(base + "/api/auth/login", {
    headers: { Origin: base },
    data: { password },
  });
  assert.equal(login.status(), 200);
  const storageState = await setup.storageState();
  for (const [label, redirect_uri, decision, js] of [
    ["HTTPS approval", tls, "approve", true],
    ["loopback HTTP approval", local, "approve", true],
    ["HTTPS denial", tls, "deny", true],
    ["manual approval without JavaScript", tls, "approve", false],
    ["manual loopback denial without JavaScript", local, "deny", false],
  ]) {
    const ctx = await browser.newContext({
      ignoreHTTPSErrors: true,
      storageState,
      javaScriptEnabled: js,
    });
    const page = await ctx.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("console", (msg) => {
      if (/content security policy|form-action|script-src/i.test(msg.text()))
        errors.push("CSP");
    });
    page.on("pageerror", () => errors.push("script error"));
    const code_verifier = secret();
    const state = secret() + ' &+%"</script>中文';
    const resource = base + "/mcp";
    const query = new URLSearchParams({
      client_id,
      redirect_uri,
      scope: "hosts:read exec",
      state,
      resource,
      code_challenge: createHash("sha256")
        .update(code_verifier)
        .digest("base64url"),
      code_challenge_method: "S256",
      response_type: "code",
    });
    const consent = await page.goto(base + "/oauth/authorize?" + query);
    assert.equal(consent.status(), 200);
    assert.match(
      consent.headers()["content-security-policy"],
      /form-action 'self'/,
    );
    assert.equal(await page.locator("input:checked").count(), 0);
    if (decision === "approve") {
      await page.check('[name="grant_scope"][value="hosts:read"]');
      await page.check('[name="grant_host"][value="*"]');
    }
    const before = calls.length;
    const posted = page
      .waitForResponse(
        (r) =>
          r.url() === base + "/oauth/authorize" &&
          r.request().method() === "POST",
      )
      .catch(() => {
        throw new Error(
          label +
            ": no callback response, local callbacks=" +
            (calls.length - before) +
            ", CSP reports=" +
            errors.length,
        );
      });
    await page
      .locator('button[value="' + decision + '"]')
      .click({ noWaitAfter: true });
    const response = await posted;
    if (response.status() !== 200) {
      await delay(250);
      throw new Error(
        label +
          ": browser consent returned " +
          response.status() +
          ", local callbacks=" +
          (calls.length - before) +
          ", CSP reports=" +
          errors.length,
      );
    }
    assert.equal(response.headers()["cache-control"], "no-store");
    assert.equal(response.headers()["referrer-policy"], "no-referrer");
    assert.equal(response.headers().location, undefined);
    if (!js) {
      const manual = page.locator("a#return-to-client");
      await manual.waitFor();
      assert.equal(calls.length, before);
      await manual.click();
    }
    await page.waitForURL(
      (u) =>
        u.origin === new URL(redirect_uri).origin && u.pathname === "/return",
    );
    assert.deepEqual(errors, []);
    assert.equal(calls.length, before + 1);
    const { url, method, referer } = calls[before];
    assert.equal(method, "GET");
    assert.equal(referer, undefined);
    const p = url.searchParams;
    assert.equal(p.get("state"), state);
    assert.equal(p.get("iss"), base);
    assert.equal(p.get("existing"), "kept");
    if (decision === "approve") {
      assert.equal(p.has("error"), false);
      assert.equal(p.get("scope"), "hosts:read");
      assert.equal(p.getAll("code").length, 1);
      const form = {
        client_id,
        redirect_uri,
        resource,
        code_verifier,
        code: p.get("code"),
        grant_type: "authorization_code",
      };
      const token = await setup.request.post(base + "/oauth/token", { form });
      assert.equal(token.status(), 200);
      assert.ok((await token.json()).access_token);
      const replay = await setup.request.post(base + "/oauth/token", { form });
      assert.equal(replay.status(), 400);
    } else {
      assert.equal(p.get("error"), "access_denied");
      assert.equal(p.has("code"), false);
    }
    await ctx.close();
    console.log("PASS", label);
  }
} finally {
  await browser?.close();
  if (gateway && gateway.exitCode === null && gateway.signalCode === null) {
    const gone = once(gateway, "exit");
    gateway.kill("SIGTERM");
    await gone;
  }
  for (const client of clients) client.close();
  await rm(root, { recursive: true, force: true });
}
