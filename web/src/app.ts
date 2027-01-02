import "./style.css";
import { icon, logo } from "./icons";
import { installCredentialView } from "./credential-view";
import { api, APIError, setCSRF } from "./api";
import { t, getLocale, setLocale, onLocaleChange } from "./i18n";
import {
  el,
  button,
  input,
  select,
  checkbox,
  field,
  dialog,
  notify,
  showError,
  confirmAction,
  promptValue,
  bytes,
  when,
  listData,
  badge,
} from "./ui";
import { TerminalWorkspace, SessionInfo, isActiveSession } from "./terminal";
import { FileWorkspace } from "./files";
import { copyTextToClipboard } from "./upstream/clipboard";

const app = document.querySelector<HTMLElement>("#app")!;
let hosts: any[] = [];
let sessions: SessionInfo[] = [];
let snippets: any[] = [];
let currentPage = "workspace";
let searchValue = "";
let groupValue = "all";
let sortValue = "name";
let workspace: TerminalWorkspace | undefined;
let fileWorkspace: FileWorkspace | undefined;
let pages = new Map<string, HTMLElement>();
let sideHosts: HTMLElement;
let topSearch: HTMLInputElement;
let side: HTMLElement;
let menu: HTMLButtonElement;
let shade: HTMLElement;
const narrow = matchMedia("(max-width: 700px)");
function drawer(open: boolean) {
  const visible = narrow.matches && open;
  side.classList.toggle("mobile-open", visible);
  side.inert = narrow.matches && !visible;
  menu.setAttribute("aria-expanded", String(visible));
  shade.hidden = !visible;
  const main = app.querySelector("main.main");
  main?.toggleAttribute("inert", visible);
}
narrow.addEventListener("change", () => {
  if (side?.isConnected) {
    drawer(false);
    searchLabel(currentPage);
  }
});
document.addEventListener("keydown", (event) => {
  if (
    !authenticated ||
    !side?.isConnected ||
    event.isComposing ||
    document.querySelector("dialog[open]")
  )
    return;
  if (
    event.key === "Escape" &&
    (side.classList.contains("mobile-open") || event.target === topSearch)
  ) {
    event.preventDefault();
    topSearch.value = "";
    filterSearch();
    drawer(false);
    if (narrow.matches) menu.focus();
    else topSearch.blur();
  }
});
function filterSearch() {
  searchValue = topSearch.value.trim();
  if (currentPage === "jobs") filterJobs();
  else if (currentPage === "snippets") renderSnippets();
  else renderHosts();
}
function revealResults() {
  if (narrow.matches && !["jobs", "snippets"].includes(currentPage)) {
    drawer(true);
    side.scrollTop = 0;
    sideHosts.scrollTop = 0;
  }
}
function tool(name: string, fn: () => unknown, cls = "icon-button") {
  const b = button("", fn, cls);
  b.title = t(name === "menu" ? "menuLabel" : name);
  b.setAttribute("aria-label", b.title);
  b.append(icon(name));
  return b;
}
let statusLine: HTMLElement;
let refreshTimer: ReturnType<typeof setTimeout> | undefined;
let authenticated = false;
let sessionRefresh:
  | { workspace: TerminalWorkspace; promise: Promise<void> }
  | undefined;
let pendingConnections = new Set<string>();
let sessionSignature = "";
let sessionDelay = 5000;
let nextSessionRefresh = 0;
let offline = false;
let jobsRequest = 0;
let challengeTimer: ReturnType<typeof setInterval> | undefined;
const shownChallenges = new Set<string>();

function stored(key: string, fallback = "") {
  try {
    return localStorage.getItem("cloudssh-go-" + key) || fallback;
  } catch {
    return fallback;
  }
}
function savePreference(key: string, value: string) {
  try {
    localStorage.setItem("cloudssh-go-" + key, value);
  } catch {}
}
function applyTheme() {
  const setting = stored("theme", "dark");
  const effective =
    setting === "system"
      ? matchMedia("(prefers-color-scheme:dark)").matches
        ? "dark"
        : "light"
      : setting;
  document.documentElement.dataset.theme = setting;
  document.documentElement.dataset.effectiveTheme = effective;
  document
    .querySelector("meta[name=theme-color]")
    ?.setAttribute("content", effective === "light" ? "#f6f8f3" : "#0c1012");
  workspace?.refreshPreferences();
}
applyTheme();
matchMedia("(prefers-color-scheme:dark)").addEventListener(
  "change",
  applyTheme,
);
function updateViewport() {
  const viewport = window.visualViewport;
  document.documentElement.style.setProperty(
    "--viewport-height",
    `${viewport?.height || innerHeight}px`,
  );
  document.documentElement.style.setProperty(
    "--viewport-top",
    `${viewport?.offsetTop || 0}px`,
  );
  workspace?.resizeAll();
}
window.visualViewport?.addEventListener("resize", updateViewport);
window.visualViewport?.addEventListener("scroll", updateViewport);
updateViewport();
window.addEventListener("offline", () => {
  if (authenticated && workspace) {
    offline = true;
    updateConnectionStatus();
  }
  notify(t("offline"), { variant: "warning" });
});

async function boot() {
  try {
    let me;
    try {
      me = await api.me();
    } catch (e) {
      const status = await api.status();
      if (!status.initialized || (e instanceof APIError && e.status === 401)) {
        renderLogin(status);
        return;
      }
      throw e;
    }
    if (!me?.authenticated || !me.csrf_token) {
      renderLogin(await api.status());
      return;
    }
    setCSRF(me.csrf_token);
    authenticated = true;
    await renderApp();
  } catch (e) {
    app.replaceChildren();
    const box = el("div", "boot");
    box.append(
      el("h1", "", "GoSSH"),
      el("p", "", e instanceof Error ? e.message : String(e)),
      button(t("retry"), boot, "primary"),
    );
    app.append(box);
  }
}

function renderLogin(status: any) {
  authenticated = false;
  clearTimeout(refreshTimer);
  stopChallengePolling();
  sessionRefresh = undefined;
  jobsRequest++;
  workspace?.dispose();
  workspace = undefined;
  fileWorkspace?.dispose();
  fileWorkspace = undefined;
  app.replaceChildren();
  const shell = el("main", "login-shell");
  const aside = el("section", "login-story");
  const initial = !status.initialized;
  document.title = t(initial ? "setup" : "login") + " · GoSSH";
  aside.append(logo(), el("h1", "", "GoSSH"));
  const card = el("form", "login-card");
  card.append(aside);
  if (initial) card.append(el("h2", "", t("setup")));
  const password = input("", "password");
  password.name = "password";
  password.autocomplete = initial ? "new-password" : "current-password";
  password.required = true;
  password.minLength = initial ? 12 : 1;
  const token = input("", "password");
  token.autocomplete = "off";
  const error = el("p", "form-error");
  if (initial && !status.setup_enabled) {
    card.append(
      el("p", "prose", t("setupDisabled")),
      button(t("refresh"), boot, "primary"),
    );
  } else {
    if (initial) {
      token.required = true;
      card.append(
        field(t("setupToken"), token),
        el("p", "muted", t("passwordHint")),
      );
    }
    const label = el("label", "field-label", t("password"));
    label.htmlFor = password.id = "login-password";
    const passwordBox = el("div", "password-box");
    const toggle = button(
      "",
      () => {
        password.type = password.type === "password" ? "text" : "password";
        updateToggle();
      },
      "icon-button",
    );
    function updateToggle() {
      const visible = password.type === "text";
      toggle.replaceChildren(icon(visible ? "hidden" : "eye"));
      toggle.setAttribute(
        "aria-label",
        (toggle.title = t(visible ? "hideLoginPassword" : "showLoginPassword")),
      );
    }
    updateToggle();
    passwordBox.append(password, toggle);
    const group = el("div", "field");
    group.append(label, passwordBox);
    error.setAttribute("role", "alert");
    card.append(group, error);
    const submit = el("button", "primary", initial ? t("setup") : t("login"));
    submit.type = "submit";
    card.append(submit);
    card.onsubmit = async (e) => {
      e.preventDefault();
      if (submit.disabled) return;
      submit.disabled = true;
      password.type = "password";
      updateToggle();
      submit.textContent = t(initial ? "setupPending" : "loginPending");
      error.textContent = "";
      try {
        const result = initial
          ? await api.setup(password.value, token.value)
          : await api.login(password.value);
        password.value = "";
        token.value = "";
        setCSRF(result.csrf_token);
        authenticated = true;
        const next = new URL(location.href).searchParams.get("next");
        if (
          next &&
          next.startsWith("/") &&
          !next.startsWith("//") &&
          !next.includes("\\")
        ) {
          location.assign(next);
          return;
        }
        await renderApp();
      } catch (err) {
        error.textContent = err instanceof Error ? err.message : String(err);
      } finally {
        submit.disabled = false;
        submit.textContent = t(initial ? "setup" : "login");
      }
    };
  }
  const lang = button(
    getLocale() === "zh" ? "English" : "简体中文",
    () => {
      setLocale(getLocale() === "zh" ? "en" : "zh");
      renderLogin(status);
    },
    "text-button",
  );
  aside.append(lang);
  shell.append(card);
  app.append(shell);
  if (!narrow.matches) (initial ? token : password).focus();
}

async function renderApp() {
  app.replaceChildren();
  pages.clear();
  sessions = [];
  stopChallengePolling();
  shownChallenges.clear();
  pendingConnections = new Set();
  sessionRefresh = undefined;
  sessionSignature = "";
  sessionDelay = 5000;
  nextSessionRefresh = 0;
  offline = false;
  jobsRequest++;
  clearTimeout(refreshTimer);
  const layout = el("div", "app-layout");
  const top = el("header", "topbar");
  searchValue = "";
  groupValue = "all";
  const brand = button("GoSSH", () => showPage("workspace"), "brand");
  brand.prepend(logo());
  menu = tool(
    "menu",
    () => drawer(!side.classList.contains("mobile-open")),
    "icon-button mobile-only",
  );
  menu.setAttribute("aria-controls", "navigation");
  shade = el("div", "drawer-shade");
  shade.onclick = () => {
    drawer(false);
    menu.focus();
  };
  topSearch = input("", "search", t("search"));
  topSearch.id = "global-search";
  topSearch.setAttribute("aria-label", t("search"));
  topSearch.oninput = () => {
    filterSearch();
    revealResults();
  };
  topSearch.onfocus = revealResults;
  topSearch.onclick = revealResults;
  const search = el("div", "global-search");
  search.append(icon("search"), topSearch);
  top.append(
    menu,
    brand,
    search,
    button("MCP", () => showPage("mcp"), "top-pill"),
    tool("jobs", () => showPage("jobs")),
    tool("settings", () => showPage("settings")),
  );
  side = el("aside", "sidebar");
  side.id = "navigation";
  const sidebarHead = el("div", "sidebar-heading");
  sidebarHead.append(
    el("span", "eyebrow", t("hosts")),
    button("+", () => hostDialog(), "icon-button"),
  );
  sidebarHead.querySelector("button")!.setAttribute("aria-label", t("newHost"));
  const filter = el("div", "host-filter");
  const groups = select(
    [
      ["all", t("all")],
      ["favorites", t("favorites")],
    ],
    "all",
  );
  groups.id = "group-filter";
  groups.onchange = () => {
    groupValue = groups.value;
    renderHosts();
  };
  const sorter = select(
    [
      ["name", t("name")],
      ["recent", t("recent")],
    ],
    sortValue,
  );
  sorter.onchange = () => {
    sortValue = sorter.value;
    renderHosts();
  };
  groups.setAttribute("aria-label", t("group"));
  sorter.setAttribute("aria-label", t("sort"));
  filter.append(groups, sorter);
  sideHosts = el("div", "host-list");
  const sideActions = el("div", "sidebar-actions");
  sideActions.append(
    button(t("import"), () => importDialog(), "text-button"),
    button(t("export"), exportHosts, "text-button"),
  );
  const nav = el("nav", "side-nav");
  for (const key of [
    "workspace",
    "sessions",
    "files",
    "jobs",
    "tunnels",
    "snippets",
    "mcp",
    "audit",
    "settings",
  ]) {
    const b = button(t(key), () => showPage(key), "nav-button");
    b.prepend(icon(key));
    b.dataset.page = key;
    nav.append(b);
  }
  side.append(sidebarHead, filter, sideHosts, sideActions, nav);
  const main = el("main", "main");
  for (const key of [
    "workspace",
    "sessions",
    "files",
    "jobs",
    "tunnels",
    "snippets",
    "mcp",
    "audit",
    "settings",
  ]) {
    const p = el(
      "section",
      `page ${key === "workspace" ? "workspace-page" : ""}`,
    );
    p.dataset.page = key;
    p.hidden = key !== "workspace";
    pages.set(key, p);
    main.append(p);
  }
  workspace = new TerminalWorkspace(
    pages.get("workspace")!,
    (id) => hosts.find((h) => h.id === id)?.name || id,
    () => (hosts.length ? hostPicker() : hostDialog()),
  );
  workspace.onSessionEnded = () => {
    sessionRefresh = undefined;
    void refreshSessions().catch(() => {});
  };
  fileWorkspace = new FileWorkspace(
    pages.get("files")!,
    () => hosts,
    () => {
      void refreshSessions();
    },
  );
  const footer = el("footer", "statusbar");
  statusLine = el("span", "", t("connectionAlive"));
  const resource = button(t("resources"), showResources, "text-button");
  footer.append(el("span", "status-dot online"), statusLine, resource);
  layout.append(top, shade, side, main, footer);
  app.append(layout);
  drawer(false);
  const target = workspace;
  await Promise.all([refreshHosts(), refreshSessions()]);
  if (workspace !== target) return;
  const requestedPage = location.hash.slice(1);
  showPage(pages.has(requestedPage) ? requestedPage : "workspace", true);
  if ("serviceWorker" in navigator)
    navigator.serviceWorker.register("/sw.js").catch(() => {});
}
async function refreshHosts() {
  const target = workspace;
  const result = await api.hosts();
  if (workspace !== target) return;
  hosts = listData(result, "hosts");
  renderHosts();
  renderQuickHosts();
  fileWorkspace?.updateHosts();
  workspace?.syncSessions(sessions);
}
function connectedHosts() {
  return new Set(
    sessions
      .filter((s) =>
        ["connected", "running"].includes(s.state || s.status || ""),
      )
      .map((s) => s.host_id),
  );
}
function updateConnectionStatus() {
  const connected = connectedHosts();
  for (const dot of sideHosts.querySelectorAll<HTMLElement>("[data-host]"))
    dot.classList.toggle("online", connected.has(dot.dataset.host!));
  statusLine.previousElementSibling?.classList.toggle("online", !offline);
  if (!pendingConnections.size)
    statusLine.textContent = offline
      ? t("offline")
      : t("connectionAlive") + " · " + connected.size +
        (getLocale() === "zh" ? " 台主机" : connected.size === 1 ? " host" : " hosts");
}
function refreshSessions(): Promise<void> {
  const target = workspace;
  if (!target) return Promise.resolve();
  if (sessionRefresh?.workspace === target) return sessionRefresh.promise;
  const refresh = { workspace: target, promise: Promise.resolve() };
  sessionRefresh = refresh;
  refresh.promise = (async () => {
    const found = new Map<string, SessionInfo>();
    let offset = 0;
    for (;;) {
      const result = await api.sessions(offset);
      // A session POST may supersede this list while it is still being paged.
      if (workspace !== target || sessionRefresh !== refresh) return;
      for (const entry of listData(result, "sessions")) {
        const id = entry.id || entry.session_id;
        if (id) found.set(id, { ...entry, id });
      }
      if (!result.truncated) break;
      if (!Number.isInteger(result.next_cursor) || result.next_cursor <= offset)
        throw new Error("Invalid session pagination");
      offset = result.next_cursor;
    }
    sessions = [...found.values()];
    target.syncSessions(sessions);
    if (currentPage === "sessions") renderSessions();
    offline = false;
    updateConnectionStatus();
    const signature = JSON.stringify(
      sessions.map((s) => [s.id, s.state || s.status, s.name, s.owner]),
    );
    sessionDelay =
      signature === sessionSignature ? Math.min(30000, sessionDelay * 2) : 5000;
    sessionSignature = signature;
    nextSessionRefresh = Date.now() + sessionDelay;
  })()
    .catch((error) => {
      if (workspace !== target || sessionRefresh !== refresh) return;
      offline = true;
      sessionDelay = 5000;
      nextSessionRefresh = Date.now() + sessionDelay;
      updateConnectionStatus();
      throw error;
    })
    .finally(() => {
      if (sessionRefresh === refresh) sessionRefresh = undefined;
    });
  return refresh.promise;
}
async function loadSnippets() {
  try {
    snippets = listData(await api.snippets(), "snippets");
  } catch (e) {
    showError(e);
  }
}
function renderHosts() {
  if (!sideHosts) return;
  sideHosts.replaceChildren();
  const groups = document.querySelector<HTMLSelectElement>("#group-filter");
  if (groups) {
    const previous = groupValue;
    groups.replaceChildren();
    for (const [v, name] of [
      ["all", t("all")],
      ["favorites", t("favorites")],
      ...[...new Set(hosts.map((h) => h.group).filter(Boolean))].map((g) => [
        g,
        g,
      ]),
    ]) {
      const o = el("option", "", name);
      o.value = v;
      groups.append(o);
    }
    groups.value = previous;
    if (!groups.value) {
      groupValue = "all";
      groups.value = "all";
    }
  }
  const query = ["jobs", "snippets"].includes(currentPage)
    ? ""
    : searchValue.toLowerCase();
  const filtered = hosts
    .filter(
      (h) =>
        (groupValue === "all" ||
          (groupValue === "favorites" && h.favorite) ||
          h.group === groupValue) &&
        matchesHost(h, query),
    )
    .sort((a, b) =>
      sortValue === "recent"
        ? new Date(b.last_used || 0).getTime() -
          new Date(a.last_used || 0).getTime()
        : a.name.localeCompare(b.name),
    );
  const connected = connectedHosts();
  for (const h of filtered) {
    const card = el("div", "host-card");
    const first = el("div", "host-main");
    const connect = button(h.name, () => startSession(h), "host-name");
    connect.title = `${h.user || h.username}@${h.address}:${h.port || 22}`;
    const status = el("span", "status-dot");
    status.dataset.host = h.id;
    status.classList.toggle("online", connected.has(h.id));
    first.append(
      status,
      connect,
      button(
        h.favorite ? "★" : "☆",
        async () => {
          await api.saveHost({ favorite: !h.favorite }, h.id);
          await refreshHosts();
        },
        "star-button",
      ),
    );
    const detail = el(
      "div",
      "host-detail",
      `${h.user || h.username || ""}@${h.address}`,
    );
    const tags = el("div", "host-tags");
    for (const tag of (h.tags || []).slice(0, 3))
      tags.append(el("span", "tag", tag));
    const actions = el("div", "host-actions");
    actions.append(
      button(t("edit"), () => hostDialog(h), "text-button"),
      button(
        t("files"),
        () => {
          showPage("files");
          return fileWorkspace?.show(h.id);
        },
        "text-button",
      ),
      button("⋯", () => hostMenu(h), "text-button"),
    );
    card.append(first, detail, tags, actions);
    sideHosts.append(card);
  }
  if (!filtered.length)
    sideHosts.append(
      el("p", "empty-small", hosts.length ? t("noMatch") : t("newHost")),
    );
}
function matchesHost(h: any, query: string) {
  return [
    h.name,
    h.address,
    h.user || h.username,
    h.group,
    ...(h.tags || []),
    h.notes,
  ]
    .join(" ")
    .toLowerCase()
    .includes(query);
}
function rankedHosts() {
  return [...hosts].sort(
    (a, b) =>
      Number(!!b.favorite) - Number(!!a.favorite) ||
      (Date.parse(b.last_used) || 0) - (Date.parse(a.last_used) || 0) ||
      a.name.localeCompare(b.name),
  );
}
function hostRow(h: any, cls: string, close?: () => void) {
  const row = button(
    "",
    () => {
      close?.();
      return startSession(h);
    },
    cls,
  );
  const info = el("span", "host-info");
  info.append(
    el("strong", "", h.name),
    el(
      "small",
      "",
      h.user || h.username
        ? (h.user || h.username) + "@" + h.address
        : h.address,
    ),
  );
  row.append(icon("workspace"), info, icon("arrow"));
  return row;
}
function renderQuickHosts() {
  const section = pages
    .get("workspace")!
    .querySelector<HTMLElement>(".terminal-empty")!;
  section.replaceChildren(
    el("h2", "", t(hosts.length ? "quickConnect" : "hosts")),
  );
  if (hosts.length) {
    const list = el("div", "quick-list");
    for (const h of rankedHosts().slice(0, 4))
      list.append(hostRow(h, "quick-host"));
    section.append(list);
  }
  const actions = el("div", "actions");
  if (hosts.length > 4)
    actions.append(button(t("browseHosts"), hostPicker, "primary"));
  actions.append(
    button(
      "+ " + t("newHost"),
      () => hostDialog(),
      hosts.length ? "" : "primary",
    ),
  );
  section.append(actions);
}
function hostPicker() {
  drawer(false);
  const d = dialog(t("chooseHost"));
  const query = input("", "search", t("search"));
  query.setAttribute("aria-label", t("search"));
  const list = el("div", "picker-list");
  const sorted = rankedHosts();
  function refresh() {
    const q = query.value.trim().toLowerCase();
    list.replaceChildren(
      ...sorted
        .filter((h) => matchesHost(h, q))
        .map((h) => hostRow(h, "picker-row", d.close)),
    );
    if (!list.childElementCount)
      list.append(el("p", "empty-small", t("noMatch")));
    list.scrollTop = 0;
  }
  query.oninput = refresh;
  query.onkeydown = (e) => {
    if (e.isComposing) return;
    if (e.key === "Escape") {
      e.preventDefault();
      d.close();
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      list.querySelector("button")?.focus();
    }
    if (e.key === "Enter" && list.querySelectorAll("button").length === 1)
      list.querySelector("button")?.click();
  };
  d.body.append(query, list);
  refresh();
  if (!narrow.matches) query.focus();
  d.footer.append(
    button(
      t("newHost"),
      () => {
        d.close();
        hostDialog();
      },
      "primary",
    ),
  );
}
async function startSession(host: any, tmux = false) {
  const target = workspace;
  if (!target) return;
  const pending = pendingConnections;
  const key = host.id + ":" + tmux;
  if (pending.has(key)) return;
  pending.add(key);
  drawer(false);
  startChallengePolling();
  statusLine.textContent = `${t("connecting")} · ${host.name}`;
  try {
    const session = await api.openSession(host.id, tmux);
    if (workspace !== target) return;
    sessionRefresh = undefined;
    host.last_used = new Date().toISOString();
    renderQuickHosts();
    await openSession(session.session || session, true);
    if (workspace === target) await refreshSessions();
  } catch (e) {
    if (workspace !== target) return;
    if (
      e instanceof APIError &&
      /HOST_KEY|FINGERPRINT|UNTRUSTED/i.test(e.code)
    ) {
      await trustDialog(host);
    } else showError(e);
  } finally {
    pending.delete(key);
    if (workspace === target && !pending.size) {
      stopChallengePolling();
      updateConnectionStatus();
    }
  }
}
async function openSession(session: SessionInfo, requestControl = false) {
  // Creation and recovery explicitly refresh the list after opening.
  showPage("workspace", requestControl);
  drawer(false);
  await workspace?.open(session, requestControl);
}
function startChallengePolling() {
  if (challengeTimer) return;
  challengeTimer = setInterval(() => {
    void checkChallenges().catch(() => {});
  }, 800);
  void checkChallenges().catch(() => {});
}
function stopChallengePolling() {
  clearInterval(challengeTimer);
  challengeTimer = undefined;
}
async function checkChallenges() {
  const poll = challengeTimer;
  const result = await api.authChallenges();
  if (!poll || challengeTimer !== poll) return;
  for (const ch of listData(result, "challenges")) {
    const id = ch.id || ch.challenge_id;
    if (shownChallenges.has(id)) continue;
    shownChallenges.add(id);
    const d = dialog(t("otp"));
    d.body.append(el("p", "prose", ch.instruction || ch.name || t("otpHint")));
    const questions = ch.questions || [ch.prompt || t("otp")];
    const answers = questions.map((q: any, i: number) => {
      const echo =
        typeof q === "object" ? q.echo : (ch.echos || ch.echo || [])[i];
      const f = input("", echo ? "text" : "password");
      f.autocomplete = "off";
      d.body.append(
        field(typeof q === "string" ? q : q.text || q.prompt || t("otp"), f),
      );
      return f;
    });
    d.footer.append(
      button(t("cancel"), () => d.close()),
      button(
        t("finish"),
        async () => {
          await api.answerChallenge(
            id,
            answers.map((a: HTMLInputElement) => a.value),
          );
          answers.forEach((a: HTMLInputElement) => (a.value = ""));
          d.close();
        },
        "primary",
      ),
    );
    d.el.addEventListener("close", () => shownChallenges.delete(id));
  }
}
function hostDialog(host?: any, duplicate = false) {
  const d = dialog(host ? t("edit") : t("newHost"), true);
  const form = el("form", "form-grid");
  const name = input(duplicate ? `${host?.name || ""} copy` : host?.name || "");
  const address = input(host?.address || "");
  address.autocapitalize = "off";
  const user = input(host?.user || host?.username || "root");
  const port = input(String(host?.port || 22), "number");
  port.min = "1";
  port.max = "65535";
  const group = input(host?.group || "");
  const tags = input((host?.tags || []).join(", "));
  const notes = el("textarea");
  notes.value = host?.notes || "";
  const jump = input((host?.jump_hosts || []).join(", "));
  const favorite = checkbox(t("favorite"), !!host?.favorite);
  const storedType = host?.auth_type || host?.auth?.type || "password";
  const originalType = storedType === "private_key" ? "key" : storedType;
  const authType = select(
    [
      ["password", t("password")],
      ["key", t("privateKey")],
      ["keyboard-interactive", t("otp")],
    ],
    originalType,
  );
  const password = input(
    "",
    "password",
    host && !duplicate ? t("authSaved") : "",
  );
  password.autocomplete = "new-password";
  const key = el("textarea", "code-input");
  key.placeholder =
    host && !duplicate ? t("authSaved") : "-----BEGIN OPENSSH PRIVATE KEY-----";
  key.autocomplete = "off";
  key.spellcheck = false;
  const passphrase = input(
    "",
    "password",
    host && !duplicate ? t("authSaved") : "",
  );
  passphrase.autocomplete = "new-password";
  for (const [label, value] of [
    [t("name"), name],
    [t("address"), address],
    [t("username"), user],
    [t("port"), port],
    [t("group"), group],
    [t("tags"), tags],
    [t("auth"), authType],
    [t("password"), password],
    [t("privateKey"), key],
    [t("passphrase"), passphrase],
    [t("jump"), jump],
    [t("notes"), notes],
  ] as [string, HTMLElement][])
    form.append(field(label, value));
  form.append(favorite.el);
  const conditional = () => {
    password.closest<HTMLElement>(".field")!.hidden = authType.value === "key";
    key.closest<HTMLElement>(".field")!.hidden = authType.value !== "key";
    passphrase.closest<HTMLElement>(".field")!.hidden =
      authType.value !== "key";
  };
  authType.onchange = conditional;
  conditional();
  d.body.append(form);
  // The read-only preview is separate from all editable fields and form data.
  const hideCredential =
    host?.id && host.has_credential && !duplicate
      ? installCredentialView(d, host.id)
      : undefined;
  d.el.addEventListener(
    "close",
    () => {
      password.value = key.value = passphrase.value = "";
    },
    { once: true },
  );
  const submit = button(
    t("save"),
    async () => {
      if (!name.value.trim() || !address.value.trim() || !user.value.trim()) {
        notify(t("nameRequired"));
        return;
      }
      const data: any = {
        name: name.value.trim(),
        address: address.value.trim(),
        user: user.value.trim(),
        port: Number(port.value),
        group: group.value.trim(),
        tags: tags.value
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
        notes: notes.value,
        jump_hosts: jump.value
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
        favorite: favorite.input.checked,
      };
      hideCredential?.();
      const auth: any = { type: authType.value };
      if (authType.value === "key") {
        if (key.value) auth.private_key = key.value;
        if (passphrase.value) auth.passphrase = passphrase.value;
      } else if (password.value) {
        auth.password = password.value;
      }
      if (
        !host ||
        duplicate ||
        Object.keys(auth).length > 1 ||
        authType.value !== originalType
      )
        data.auth = auth;
      const result = await api.saveHost(data, duplicate ? undefined : host?.id);
      password.value = "";
      key.value = "";
      passphrase.value = "";
      d.close();
      await refreshHosts();
      notify(t("hostCreated"));
      return result;
    },
    "primary",
  );
  d.footer.append(
    button(t("cancel"), () => d.close()),
    submit,
  );
  form.onsubmit = (e) => {
    e.preventDefault();
    submit.click();
  };
  name.focus();
}
async function hostMenu(host: any) {
  const d = dialog(host.name);
  const list = el("div", "menu-list");
  list.append(
    button(t("connect"), () => {
      d.close();
      return startSession(host);
    }),
    button(t("tmux"), () => {
      d.close();
      return startSession(host, true);
    }),
    button(t("probe"), () => {
      d.close();
      return trustDialog(host);
    }),
    button(t("test"), async () => {
      startChallengePolling();
      try {
        const result = await api.connect(host.id);
        notify(result.state || t("connected"));
        await refreshHosts();
      } finally {
        stopChallengePolling();
      }
    }),
    button(t("duplicate"), () => {
      d.close();
      hostDialog(host, true);
    }),
    button(t("copyId"), async () => {
      notify(
        (await copyTextToClipboard(host.id)) ? t("copied") : t("copyFailed"),
      );
    }),
    button(
      t("delete"),
      async () => {
        if (
          await confirmAction({
            title: t("delete"),
            message: t("confirmDelete") + "\n" + host.name,
            variant: "danger",
            confirmText: t("delete"),
          })
        ) {
          await api.deleteHost(host.id);
          d.close();
          await refreshHosts();
        }
      },
      "danger",
    ),
  );
  d.body.append(list, el("p", "muted", t("tmuxHint")));
}
async function trustDialog(host: any) {
  const result = await api.probe(host.id);
  const fingerprint = result.fingerprint || result.sha256;
  if (!fingerprint) throw new Error("No fingerprint returned");
  const d = dialog(t("fingerprint"));
  d.body.append(
    el("p", "", `${host.name} · ${host.address}:${host.port || 22}`),
    el("pre", "fingerprint", fingerprint),
    el("p", "prose", t("trustHint")),
  );
  if (result.changed) d.body.append(el("p", "form-error", "HOST KEY CHANGED"));
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("trust"),
      async () => {
        await api.trust(host.id, fingerprint);
        d.close();
        notify(t("saved"));
      },
      "primary",
    ),
  );
}
async function importDialog() {
  const d = dialog(t("import"), true);
  const format = select(
    [
      ["json", "JSON"],
      ["openssh", "OpenSSH config"],
      ["known_hosts", "known_hosts"],
    ],
    "json",
  );
  const text = el("textarea", "code-input large");
  text.spellcheck = false;
  const file = input("", "file");
  file.onchange = () => {
    void (async () => {
      const f = file.files?.[0];
      if (f) {
        if (f.size > 2 * 1024 * 1024) throw new Error("Import limit 2 MiB");
        text.value = await f.text();
      }
    })().catch(showError);
  };
  d.body.append(el("p", "prose", t("importHint")), format, file, text);
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("import"),
      async () => {
        const result = await api.importHosts(text.value, format.value);
        text.value = "";
        d.close();
        await refreshHosts();
        if (result.warnings?.length || result.matches) {
          const report = dialog(t("import"), true);
          report.body.append(
            el(
              "pre",
              "log-output",
              JSON.stringify(result, null, 2).slice(0, 65536),
            ),
          );
          report.footer.append(button(t("close"), () => report.close()));
        } else notify(t("saved"));
      },
      "primary",
    ),
  );
}
async function exportHosts() {
  const result = await api.exportHosts();
  const blob = new Blob([JSON.stringify(result, null, 2)], {
    type: "application/json",
  });
  downloadBlob(blob, "gossh-hosts.json");
}
function downloadBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = el("a");
  a.href = url;
  a.download = name;
  a.rel = "noreferrer";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function searchLabel(key: string) {
  topSearch.placeholder = t(
    key === "jobs"
      ? "searchJobs"
      : key === "snippets"
        ? "searchSnippets"
        : narrow.matches
          ? "searchShort"
          : "search",
  );
  topSearch.setAttribute("aria-label", topSearch.placeholder);
}
function showPage(key: string, sessionsReady = false) {
  if (currentPage !== key && searchValue) {
    searchValue = topSearch.value = "";
    renderHosts();
  }
  currentPage = key;
  document.title = t(key) + " · GoSSH";
  searchLabel(key);
  history.replaceState(
    null,
    "",
    location.pathname + location.search + "#" + key,
  );
  clearTimeout(refreshTimer);
  for (const [name, p] of pages) p.hidden = name !== key;
  document.querySelectorAll<HTMLElement>(".nav-button").forEach((b) => {
    const active = b.dataset.page === key;
    b.classList.toggle("active", active);
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  drawer(false);
  const load = async () => {
    if (key === "sessions") {
      if (sessionsReady) renderSessions();
      else await refreshSessions();
    } else if (key === "files") {
      await fileWorkspace?.show();
    } else if (key === "jobs") {
      await renderJobs();
    } else if (key === "tunnels") {
      await renderTunnels();
    } else if (key === "snippets") {
      await loadSnippets();
      renderSnippets();
    } else if (key === "mcp") {
      await renderMCP();
    } else if (key === "audit") {
      await renderAudit();
    } else if (key === "settings") renderSettings();
    else {
      workspace?.resizeAll();
      if (!sessionsReady) await refreshSessions();
    }
  };
  void load().catch(showError);
}
function pageHeader(
  page: HTMLElement,
  title: string,
  actions: HTMLElement[] = [],
) {
  page.replaceChildren();
  const h = el("header", "page-header");
  h.append(el("h1", "", title));
  const a = el("div", "actions");
  a.append(...actions);
  h.append(a);
  page.append(h);
  return page;
}
function recordHeading(name: string, state: string) {
  const heading = el("header", "record-heading");
  heading.append(el("h3", "", name), badge(state));
  return heading;
}

function recordDetails(id: string, ...extra: HTMLElement[]) {
  const details = el("details", "record-details");
  const line = el("div", "record-id");
  line.append(
    el("code", "", id),
    button(t("copyId"), async () => {
      notify((await copyTextToClipboard(id)) ? t("copied") : t("copyFailed"));
    }, "text-button"),
  );
  details.append(el("summary", "", t("details")), ...extra, line);
  return details;
}

function renderSessions() {
  const page = pages.get("sessions");
  if (!page) return;
  pageHeader(page, t("sessions"), [
    button(t("refresh"), refreshSessions),
    button(t("newSession"), hostPicker, "primary"),
  ]);
  const cards = el("div", "session-cards");
  for (const s of sessions.filter(isActiveSession)) {
    const card = el("article", "session-card");
    const host = hosts.find((h) => h.id === s.host_id)?.name;
    const name = s.name && s.name !== "Terminal" ? s.name : host || s.name || t("newSession");
    const owner = s.owner?.startsWith("oauth:") ? "MCP"
      : s.owner?.startsWith("web:") ? "Web" : s.owner || t("observe");
    const meta = [host !== name && host, s.tmux ? "tmux" : "SSH", owner];
    card.append(
      recordHeading(name, s.state || s.status || "unknown"),
      el("p", "muted", meta.filter(Boolean).join(" · ")),
      recordDetails(s.id, ...(s.owner && s.owner !== owner ? [el("p", "muted", s.owner)] : [])),
    );
    const actions = el("div", "actions");
    actions.append(
      button(t("view"), () => openSession(s)),
      button(t("recover"), async () => {
        const target = workspace;
        const result = await api.control(s.id, "reconnect");
        if (!target || workspace !== target) return;
        sessionRefresh = undefined;
        // The Go handler returns ShellInfo directly. A recovered tmux shell
        // can have a different state from the one on the original card.
        const recovered =
          result.session || (result.session_id || result.id ? result : s);
        await openSession(recovered, true);
        if (workspace === target) await refreshSessions();
      }),
      button(
        t("terminate"),
        async () => {
          if (
            await confirmAction({
              title: t("terminate"),
              message: t("disconnectConfirm"),
              variant: "danger",
            })
          ) {
            await api.control(s.id, "close");
            sessionRefresh = undefined;
            await refreshSessions();
          }
        },
        "danger quiet",
      ),
    );
    card.append(actions);
    cards.append(card);
  }
  if (!cards.childElementCount) cards.append(el("p", "empty-small", t("none")));
  page.append(cards);
}

function filterJobs() {
  const query = searchValue.trim().toLowerCase();
  const page = pages.get("jobs")!;
  for (const row of page.querySelectorAll<HTMLTableRowElement>(
    "tbody tr[data-query]",
  ))
    row.hidden = !row.dataset.query!.includes(query);
}
async function renderJobs() {
  const page = pages.get("jobs")!;
  const sequence = ++jobsRequest;
  const [jobResponse, transferResponse] = await Promise.all([
    api.jobs(),
    api.transfers(),
  ]);
  const jobs = listData(jobResponse, "jobs").map((job: any) => ({
    ...job,
    id: job.id || job.job_id,
  }));
  const transfers = listData(transferResponse, "transfers");
  if (
    currentPage !== "jobs" ||
    sequence !== jobsRequest ||
    pages.get("jobs") !== page
  )
    return;
  clearTimeout(refreshTimer);
  pageHeader(page, t("jobs") + " · " + jobs.length, [
    button(t("refresh"), renderJobs),
    button(t("execute"), jobDialog, "primary"),
  ]);
  const table = el("table", "data-table");
  const header = el("tr");
  for (const text of [
    t("name"),
    t("status"),
    t("source"),
    t("started"),
    t("duration"),
    "",
  ])
    header.append(el("th", "", text));
  const thead = el("thead");
  thead.append(header);
  table.append(thead);
  const tbody = el("tbody");
  for (const j of jobs) {
    const row = el("tr");
    const name = el("td");
    const host = hosts.find((h) => h.id === j.host_id);
    name.append(
      button(
        j.name || j.command?.slice(0, 90) || host?.name || j.id,
        () => jobDetails(j),
        "link-button",
      ),
      el("small", "muted", j.id),
    );
    const status = el("td");
    status.append(badge(j.state || j.status || "unknown"));
    if (Number.isInteger(j.exit_code))
      status.append(el("small", "muted", "exit " + j.exit_code));
    const source = el(
      "td",
      "",
      j.source ||
        (j.owner?.startsWith("oauth:")
          ? "MCP"
          : j.owner?.startsWith("web:")
            ? "Web"
            : j.owner || "—"),
    );
    source.title = j.owner || "";
    const actions = el("td", "actions");
    actions.append(
      button(t("logs"), () => jobDetails(j)),
      button(t("cancel"), () =>
        api.jobControl(j.id, "cancel").then(renderJobs),
      ),
      button(t("retry"), () => jobDialog(j)),
      button(
        t("clear"),
        async () => {
          await api.jobControl(j.id, "delete");
          await renderJobs();
        },
        "quiet",
      ),
    );
    row.append(
      name,
      status,
      source,
      el("td", "", when(j.started_at || j.created_at)),
      el("td", "", j.duration_ms !== undefined ? `${j.duration_ms} ms` : "—"),
      actions,
    );
    row.dataset.query = [j.id, host?.name, j.state, j.owner, row.textContent]
      .join(" ")
      .toLowerCase();
    tbody.append(row);
  }
  table.append(tbody);
  const scroll = el("div", "table-scroll");
  scroll.append(table);
  page.append(scroll);
  filterJobs();
  if (!jobs.length) page.append(el("p", "empty-small", t("none")));
  const transferSection = el("section", "transfer-panel");
  transferSection.append(el("h3", "", t("transfer")));
  const transferRows = el("div", "transfer-list");
  for (const transfer of transfers) {
    const row = el("article", "transfer-row");
    const title = el(
      "div",
      "transfer-title",
      `${transfer.operation} · ${transfer.path}`,
    );
    const progress = el("progress");
    progress.max = transfer.size || 1;
    progress.value = transfer.offset || 0;
    const detail = el(
      "div",
      "muted",
      `${t(transfer.state)} · ${bytes(transfer.offset || 0)} / ${bytes(transfer.size || 0)} · ${bytes(transfer.bytes_per_second || 0)}/s · ${transfer.error || transfer.target_sha256 || transfer.id}`,
    );
    const actions = el("div", "actions");
    const control = async (action: string) => {
      await api.fs("transfer", { action, ticket_id: transfer.id });
      await renderJobs();
    };
    actions.append(
      button(t("pause"), () => control("pause")),
      button(t("cancel"), () => control("cancel")),
      button(t("retry"), () =>
        transfer.operation === "upload"
          ? fileWorkspace?.resumeUpload(transfer.id)
          : transfer.operation === "download"
            ? fileWorkspace?.download(transfer.host_id, transfer.path)
            : control("retry"),
      ),
      button(t("clear"), () => control("delete")),
    );
    row.append(title, progress, detail, actions);
    transferRows.append(row);
  }
  if (transfers.length) {
    transferSection.append(transferRows);
    page.append(transferSection);
  }
  if (
    jobs.some((j: any) =>
      ["running", "queued", "waiting_auth"].includes(j.state || j.status),
    ) ||
    transfers.some((transfer: any) =>
      ["running", "verifying", "committing"].includes(transfer.state),
    )
  )
    refreshTimer = setTimeout(() => {
      if (currentPage === "jobs" && !document.hidden)
        void renderJobs().catch(showError);
    }, 2500);
}
function jobDialog(previous?: any) {
  const d = dialog(t("execute"), true);
  const idempotencyKey = crypto.randomUUID();
  const host = select(
    hosts.map((h) => [h.id, h.name]),
    previous?.host_id || hosts[0]?.id,
  );
  if (previous?.host_id) host.disabled = true;
  const command = el("textarea", "code-input large");
  command.spellcheck = false;
  const cwd = input("");
  const timeout = input("3600", "number");
  const environment = el("textarea", "code-input");
  environment.value = "{}";
  const stdin = el("textarea", "code-input");
  stdin.autocomplete = "off";
  if (previous) d.body.append(el("p", "prose", t("retryCommand")));
  d.body.append(
    field(t("hosts"), host),
    field(t("command"), command),
    field(t("cwd"), cwd),
    field("Timeout (s)", timeout),
    field("Environment (JSON)", environment),
    field("stdin", stdin),
  );
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("run"),
      async () => {
        await api.exec({
          host_id: host.value,
          command: command.value,
          cwd: cwd.value,
          timeout_seconds: Number(timeout.value),
          background: true,
          previous_job_id: previous?.job_id || previous?.id || undefined,
          idempotency_key: idempotencyKey,
          env: JSON.parse(environment.value || "{}"),
          stdin: stdin.value,
        });
        command.value = "";
        stdin.value = "";
        environment.value = "{}";
        d.close();
        await renderJobs();
      },
      "primary",
    ),
  );
}
async function jobDetails(job: any) {
  const d = dialog(t("logs"), true);
  const summary = el("div", "job-summary");
  const stream = select(
    [
      ["stdout", "stdout"],
      ["stderr", "stderr"],
    ],
    "stdout",
  );
  const log = el("pre", "log-output");
  let cursor = 0;
  let rendered = 0;
  const load = async () => {
    const [result, status] = await Promise.all([
      api.job(job.id, cursor, stream.value),
      api.jobStatus(job.id),
    ]);
    const output =
      result.text ?? result.data ?? result.output ?? result[stream.value] ?? "";
    const text =
      typeof output === "string" ? output : JSON.stringify(output, null, 2);
    const node = document.createTextNode(text);
    log.append(node);
    rendered += text.length;
    while (rendered > 262144 && log.firstChild) {
      rendered -= log.firstChild.textContent?.length || 0;
      log.firstChild.remove();
    }
    cursor = result.next_cursor ?? result.cursor ?? cursor + text.length;
    summary.textContent = `${job.id} · ${status.state || result.state || result.status || job.state || ""} · exit=${status.exit_code ?? result.exit_code ?? "—"}${result.truncated ? " · " + t("historyGap") : ""}`;
  };
  stream.onchange = () => {
    cursor = 0;
    rendered = 0;
    log.replaceChildren();
    void load().catch(showError);
  };
  d.body.append(summary, stream, log);
  d.footer.append(
    button(t("refresh"), load),
    button(t("copy"), async () => {
      notify(
        (await copyTextToClipboard(log.textContent || ""))
          ? t("copied")
          : t("copyFailed"),
      );
    }),
    button(t("close"), () => d.close()),
  );
  await load();
}

function renderSnippets() {
  const page = pages.get("snippets")!;
  pageHeader(page, t("snippets"), [
    button(t("import"), importSnippets),
    button(t("export"), async () =>
      downloadBlob(
        new Blob([JSON.stringify(await api.exportSnippets(), null, 2)], {
          type: "application/json",
        }),
        "gossh-snippets.json",
      ),
    ),
    button(t("create"), () => snippetDialog(), "primary"),
  ]);
  const grid = el("div", "snippet-grid");
  const query = searchValue.toLowerCase();
  for (const s of snippets.filter((s) =>
    [s.name, s.command, s.group].join(" ").toLowerCase().includes(query),
  )) {
    const card = el("article", "snippet-card");
    card.append(
      el("h3", "", s.name),
      el("span", "tag", s.group || "Shell"),
      el("pre", "", s.command),
    );
    const actions = el("div", "actions");
    actions.append(
      button(t("insert"), () => {
        showPage("workspace");
        return workspace?.write(s.command);
      }),
      button(t("run"), async () => {
        if (
          await confirmAction({
            title: t("run"),
            message: t("confirmRun") + "\n\n" + s.command,
            confirmText: t("run"),
          })
        ) {
          showPage("workspace");
          await workspace?.write(s.command + "\r", false);
        }
      }),
      button(t("edit"), () => snippetDialog(s)),
      button(
        t("delete"),
        async () => {
          if (
            await confirmAction({
              title: t("delete"),
              message: t("confirmDelete"),
              variant: "danger",
            })
          ) {
            await api.deleteSnippet(s.id);
            await loadSnippets();
            renderSnippets();
          }
        },
        "danger quiet",
      ),
    );
    card.append(actions);
    grid.append(card);
  }
  page.append(grid);
}
function snippetDialog(snippet?: any) {
  const d = dialog(t("snippets"), true);
  const name = input(snippet?.name || "");
  const group = input(snippet?.group || "");
  const description = input(snippet?.description || "");
  const command = el("textarea", "code-input large");
  command.value = snippet?.command || "";
  command.spellcheck = false;
  d.body.append(
    field(t("name"), name),
    field(t("group"), group),
    field(t("notes"), description),
    field(t("command"), command),
  );
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("save"),
      async () => {
        await api.saveSnippet(
          {
            name: name.value,
            group: group.value,
            description: description.value,
            command: command.value,
          },
          snippet?.id,
        );
        d.close();
        await loadSnippets();
        renderSnippets();
      },
      "primary",
    ),
  );
}
async function importSnippets() {
  const d = dialog(t("import"), true);
  const text = el("textarea", "code-input large");
  text.value = '{"snippets":[]}';
  text.spellcheck = false;
  const file = input("", "file");
  file.accept = ".json,application/json";
  file.onchange = () => {
    void (async () => {
      const selected = file.files?.[0];
      if (!selected) return;
      if (selected.size > 2 * 1024 * 1024)
        throw new Error("Import limit 2 MiB");
      text.value = await selected.text();
    })().catch(showError);
  };
  d.body.append(file, text);
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("import"),
      async () => {
        const list = listData(JSON.parse(text.value), "snippets");
        if (list.length > 500)
          throw new Error("At most 500 snippets per import");
        await api.importSnippets(
          list.map((s: any) => ({
            name: s.name,
            group: s.group || "",
            description: s.description || "",
            command: s.command,
          })),
        );
        d.close();
        await loadSnippets();
        renderSnippets();
      },
      "primary",
    ),
  );
}

const scopeList = [
  "hosts:read",
  "exec",
  "shell",
  "files:read",
  "files:write",
  "jobs",
  "tunnels",
  "offline_access",
];
async function renderMCP() {
  const page = pages.get("mcp")!;
  const clients = listData(await api.clients(), "clients").filter(
    (client) => !client.revoked,
  );
  if (currentPage !== "mcp") return;
  pageHeader(page, t("mcp"), [
    button(t("refresh"), renderMCP),
    button(t("tools"), async () => {
      const info = await api.mcpInfo();
      const d = dialog(t("tools"), true);
      d.body.append(
        el("pre", "log-output", JSON.stringify(info.tools, null, 2)),
      );
      d.footer.append(button(t("close"), () => d.close()));
    }),
    button(t("create"), () => clientDialog(), "primary"),
  ]);
  const help = el("section", "endpoint-bar");
  const endpoint = new URL("/mcp", location.href).href;
  help.append(
    el("h3", "", t("mcpURL")),
    el("code", "endpoint", endpoint),
    button(t("copy"), async () =>
      notify((await copyTextToClipboard(endpoint)) ? t("copied") : t("copyFailed")),
    ),
  );
  page.append(help);
  const hostNames = new Map(hosts.map((h) => [h.id, h.name]));
  const grid = el("div", "client-grid");
  for (const c of clients) {
    const card = el("article", "client-card");
    const allowed: string[] = c.hosts || [];
    const names = allowed.includes("*")
      ? t("everyHost")
      : allowed.map((id) => hostNames.get(id) || id).join(", ") || t("noHosts");
    const scopes: string[] = c.scopes || [];
    const count = scopes.length === 1 ? t("singleScope") : t("scopeCount", { n: scopes.length });
    const summary = el("p", "muted", names + " · " + count);
    const permissions = el("div", "scope-list");
    for (const scope of scopes) permissions.append(el("span", "tag", scope));
    card.append(
      recordHeading(c.name || c.id, c.approved ? "approved" : "pending"),
      summary,
      recordDetails(c.id, permissions),
    );
    const actions = el("div", "actions");
    actions.append(
      button(t("edit"), () => clientDialog(c)),
      button(
        t("revoke"),
        async () => {
          if (
            await confirmAction({
              title: t("revoke"),
              message: c.name ? c.name + " · " + c.id : c.id,
              confirmText: t("revoke"),
              variant: "danger",
            })
          ) {
            await api.revokeClient(c.id);
            await renderMCP();
          }
        },
        "danger quiet",
      ),
    );
    card.append(actions);
    grid.append(card);
  }
  if (!clients.length) grid.append(el("p", "empty-small", t("none")));
  page.append(grid);
}
function clientDialog(client?: any) {
  const d = dialog(t("client"), true);
  const name = input(client?.name || "");
  const redirects = el("textarea");
  redirects.value = (client?.redirect_uris || []).join("\n");
  const scopeChecks = scopeList.map((s) => ({
    scope: s,
    ...checkbox(s, client?.scopes?.includes(s) || false),
  }));
  const hostChecks = hosts.map((h) => ({
    id: h.id,
    ...checkbox(h.name, client?.hosts?.includes(h.id) || false),
  }));
  const allHosts = checkbox(
    t("allHosts"),
    client?.hosts?.includes("*") || false,
  );
  const approved = checkbox(t("approved"), client?.approved || false);
  d.body.append(
    field(t("clientName"), name),
    field(t("redirect"), redirects),
    el("h3", "", t("scopes")),
    ...scopeChecks.map((c) => c.el),
    el("h3", "", t("allowedHosts")),
    allHosts.el,
    ...hostChecks.map((c) => c.el),
    approved.el,
  );
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("save"),
      async () => {
        const data: any = {
          scopes: scopeChecks
            .filter((c) => c.input.checked)
            .map((c) => c.scope),
          hosts: allHosts.input.checked
            ? ["*"]
            : hostChecks.filter((c) => c.input.checked).map((c) => c.id),
          approved: approved.input.checked,
          revoked: false,
        };
        if (!client) {
          data.name = name.value;
          data.redirect_uris = redirects.value
            .split("\n")
            .map((v) => v.trim())
            .filter(Boolean);
          data.token_endpoint_auth_method = "none";
        }
        await api.saveClient(data, client?.id);
        d.close();
        await renderMCP();
      },
      "primary",
    ),
  );
  if (client) {
    name.disabled = true;
    redirects.disabled = true;
  }
}
async function renderAudit() {
  const page = pages.get("audit")!;
  const events = listData(await api.audit(), "events");
  if (currentPage !== "audit") return;
  pageHeader(page, t("audit"), [button(t("refresh"), renderAudit)]);
  const table = el("table", "data-table");
  const thead = el("thead");
  const header = el("tr");
  for (const label of [
    t("time"),
    t("actor"),
    t("action"),
    t("hosts"),
    t("result"),
  ])
    header.append(el("th", "", label));
  thead.append(header);
  table.append(thead);
  const body = el("tbody");
  for (const e of events) {
    const r = el("tr");
    r.append(
      el("td", "", when(e.time || e.created_at)),
      el("td", "", e.actor || e.client_id || e.source || "—"),
      el("td", "", e.action || e.tool || ""),
      el("td", "", e.host_id || "—"),
      el("td", "", e.result || e.status || e.code || ""),
    );
    body.append(r);
  }
  table.append(body);
  const scroll = el("div", "table-scroll");
  scroll.append(table);
  page.append(scroll);
}
async function renderTunnels() {
  const page = pages.get("tunnels")!;
  const tunnels = listData(await api.tunnels(), "tunnels");
  if (currentPage !== "tunnels") return;
  pageHeader(page, t("tunnels"), [
    button(t("refresh"), renderTunnels),
    button(t("create"), () => tunnelDialog(), "primary"),
  ]);
  const cards = el("div", "session-cards");
  for (const tunnel of tunnels) {
    const card = el("article", "session-card");
    card.append(
      recordHeading(`${tunnel.kind} · ${tunnel.listen}`, tunnel.state),
      el("p", "muted", `${tunnel.location} → ${tunnel.target || "SOCKS5"}`),
      recordDetails(tunnel.id),
    );
    const actions = el("div", "actions");
    actions.append(
      button(t("stop"), async () => {
        await api.tunnel({ action: "stop", id: tunnel.id });
        await renderTunnels();
      }),
      button(t("retry"), () => tunnelDialog(tunnel)),
      button(
        t("delete"),
        async () => {
          await api.tunnel({ action: "delete", id: tunnel.id });
          await renderTunnels();
        },
        "danger quiet",
      ),
    );
    card.append(actions);
    cards.append(card);
  }
  if (!tunnels.length) cards.append(el("p", "empty-small", t("none")));
  page.append(cards);
}
function tunnelDialog(previous?: any) {
  const d = dialog(t("tunnels"));
  const host = select(
    hosts.map((h) => [h.id, h.name]),
    previous?.host_id || hosts[0]?.id,
  );
  const kind = select(
    [
      ["local", "Local"],
      ["remote", "Remote"],
      ["dynamic", "Dynamic / SOCKS5"],
    ],
    previous?.kind || "local",
  );
  const listen = input(previous?.listen || "127.0.0.1:0");
  const target = input(previous?.target || "127.0.0.1:80");
  const publicListen = checkbox(t("publicListen"));
  const sourceCIDRs = input((previous?.source_cidrs || []).join(", "));
  sourceCIDRs.placeholder = "203.0.113.25/32, 2001:db8::1/128";
  sourceCIDRs.disabled = true;
  publicListen.input.onchange = () => {
    sourceCIDRs.disabled = !publicListen.input.checked;
  };
  kind.onchange = () => {
    target.disabled = kind.value === "dynamic";
  };
  kind.onchange(new Event("change"));
  d.body.append(
    el("p", "prose", t("tunnelScope")),
    field(t("hosts"), host),
    field(t("tunnelKind"), kind),
    field(t("listen"), listen),
    field(t("target"), target),
    publicListen.el,
    field(t("sourceCIDRs"), sourceCIDRs),
    el("p", "muted", t("sourceCIDRsHelp")),
  );
  d.footer.append(
    button(t("cancel"), () => d.close()),
    button(
      t("create"),
      async () => {
        await api.tunnel({
          action: "create",
          host_id: host.value,
          kind: kind.value,
          listen: listen.value,
          target: kind.value === "dynamic" ? "" : target.value,
          allow_public: publicListen.input.checked,
          source_cidrs: publicListen.input.checked
            ? sourceCIDRs.value
                .split(",")
                .map((x) => x.trim())
                .filter(Boolean)
            : [],
        });
        d.close();
        await renderTunnels();
      },
      "primary",
    ),
  );
}
function renderSettings() {
  const page = pages.get("settings")!;
  pageHeader(page, t("settings"), [button(t("resources"), showResources)]);
  const form = el("div", "settings-grid");
  const lang = select(
    [
      ["zh", "简体中文"],
      ["en", "English"],
    ],
    getLocale(),
  );
  lang.onchange = () => {
    setLocale(lang.value as "zh" | "en");
    if (fileWorkspace?.hasActiveUploads()) {
      notify(t("languageReload"));
      return;
    }
    location.reload();
  };
  const theme = select(
    [
      ["dark", t("dark")],
      ["light", t("light")],
      ["system", t("system")],
    ],
    stored("theme", "dark"),
  );
  theme.onchange = () => {
    savePreference("theme", theme.value);
    applyTheme();
  };
  const font = input(stored("font", "13"), "number");
  font.min = "10";
  font.max = "24";
  font.onchange = () => {
    savePreference(
      "font",
      String(Math.max(10, Math.min(24, Number(font.value) || 13))),
    );
    workspace?.refreshPreferences();
  };
  const paste = checkbox(
    t("longPasteConfirm"),
    stored("paste-confirm", "on") !== "off",
  );
  paste.input.onchange = () =>
    savePreference("paste-confirm", paste.input.checked ? "on" : "off");
  const keys = el("textarea", "code-input");
  keys.value = stored("custom-keys", '[{"label":"^L","value":"\\u000c"}]');
  const saveKeys = button(t("save"), () => {
    const parsed = JSON.parse(keys.value);
    if (
      !Array.isArray(parsed) ||
      parsed.length > 16 ||
      parsed.some(
        (k) =>
          typeof k.label !== "string" ||
          typeof k.value !== "string" ||
          k.value.length > 1024,
      )
    )
      throw new Error("Invalid key list");
    savePreference("custom-keys", JSON.stringify(parsed));
    workspace?.refreshPreferences();
    notify(t("saved"));
  });
  form.append(
    field(t("language"), lang),
    field(t("theme"), theme),
    field(t("fontSize"), font),
    paste.el,
  );
  const custom = el("details", "custom-keys");
  keys.setAttribute("aria-label", t("customKeys"));
  saveKeys.className = "primary";
  custom.append(el("summary", "", t("customKeys")), keys, el("p", "muted", t("customKeyHint")), saveKeys);
  const account = el("section", "account-actions");
  account.append(
    el("h3", "", t("signInDevices")),
    button(
      t("revokeOtherDevices"),
      async () => {
        if (
          await confirmAction({
            title: t("revokeOtherDevices"),
            message: t("revokeOtherDevicesPrompt"),
            confirmText: t("revokeOtherDevices"),
            variant: "danger",
          })
        ) {
          await api.revokeOtherSessions();
          notify(t("otherDevicesRevoked"));
        }
      },
      "danger quiet",
    ),
    button(
      t("logout"),
      async () => {
        await api.logout();
        setCSRF("");
        authenticated = false;
        workspace?.dispose();
        workspace = undefined;
        fileWorkspace?.dispose();
        fileWorkspace = undefined;
        sessionRefresh = undefined;
        jobsRequest++;
        clearTimeout(refreshTimer);
        stopChallengePolling();
        await boot();
      },
      "danger quiet",
    ),
  );
  const panel = el("div", "settings-panel");
  panel.append(form, custom, account);
  page.append(panel);
}
async function showResources() {
  const d = dialog(t("resources"));
  const table = el("dl", "properties");
  const update = async () => {
    const metrics = await api.metrics();
    table.replaceChildren();
    for (const [key, value] of Object.entries(metrics)) {
      const text =
        typeof value === "number" && /bytes|rss|pss|heap|memory/.test(key)
          ? `${bytes(value)} (${value})`
          : typeof value === "object"
            ? JSON.stringify(value)
            : String(value);
      table.append(el("dt", "", key), el("dd", "", text));
    }
  };
  d.body.append(table);
  d.footer.append(
    button(t("refresh"), update),
    button(t("close"), () => d.close()),
  );
  await update();
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && authenticated) {
    workspace?.resizeAll();
    if (currentPage === "jobs") void renderJobs().catch(showError);
    if (currentPage === "workspace") void refreshSessions().catch(() => {});
  }
});
window.addEventListener("online", () => {
  if (authenticated && !document.hidden && currentPage === "workspace")
    void refreshSessions().catch(() => {});
});
window.setInterval(() => {
  if (
    authenticated &&
    workspace &&
    !document.hidden &&
    navigator.onLine &&
    currentPage === "workspace" &&
    Date.now() >= nextSessionRefresh
  )
    void refreshSessions().catch(() => {});
}, 5000);
void boot();
