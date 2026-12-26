import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import "@xterm/xterm/css/xterm.css";
import { api, websocketURL } from "./api";
import { t } from "./i18n";
import {
  el,
  button,
  notify,
  showError,
  confirmAction,
  promptValue,
  dialog,
} from "./ui";
import { TerminalTouchSelection } from "./upstream/terminal-selection";
import { copyTextToClipboard } from "./upstream/clipboard";

export interface SessionInfo {
  id: string;
  session_id?: string;
  host_id: string;
  name?: string;
  state?: string;
  status?: string;
  owner?: string;
  tmux?: boolean;
  [k: string]: any;
}

function isAppleTouchDevice(device: Navigator) {
  return /iPhone|iPad|iPod/i.test(device.userAgent) ||
    (device.platform === "MacIntel" && device.maxTouchPoints > 1);
}

// WebKit can emit only keyCode 229, only beforeinput/input, or both for
// one physical key. Defer fallback until keyup and prefer the native text.
// xterm continues to handle composition, paste and keyboard shortcuts.
function installDirectInput(
  container: HTMLElement,
  textarea: HTMLTextAreaElement,
  send: (text: string) => void,
) {
  type Key = { key: string; native: boolean };
  const controller = new AbortController();
  const options = { capture: true, signal: controller.signal };
  const down: Key[] = [];
  const pending = new Map<Key, number>();
  let composing = false;
  let compositionEnd: number | undefined;
  let lastNative: { text: string; at: number } | undefined;
  const duplicateWindowMs = 40;

  function clearKeys() {
    down.length = 0;
    for (const timer of pending.values()) clearTimeout(timer);
    pending.clear();
    lastNative = undefined;
  }
  function clearCompositionEnd() {
    clearTimeout(compositionEnd);
    compositionEnd = undefined;
  }
  function flushBefore(match?: Key) {
    for (const [key, timer] of pending) {
      if (key === match) break;
      clearTimeout(timer);
      pending.delete(key);
      if (!key.native) send(key.key);
    }
  }
  function printable(event: KeyboardEvent) {
    if (event.ctrlKey || event.altKey || event.metaKey) return "";
    if (/^[ -~]$/.test(event.key)) return event.key;
    if (!/^Key[A-Z]$/.test(event.code)) return "";
    const letter = event.code.slice(-1);
    return !!event.shiftKey !== !!event.getModifierState?.("CapsLock")
      ? letter : letter.toLowerCase();
  }
  function nativeText(text: string) {
    const match =
      down.find((key) => !key.native && key.key === text) ??
      [...pending.keys()].find((key) => key.key === text) ??
      down.find((key) => !key.native && !key.key);
    flushBefore(match);
    if (match) {
      match.native = true;
      clearTimeout(pending.get(match));
      pending.delete(match);
    } else {
      lastNative = { text, at: performance.now() };
    }
    textarea.value = "";
    send(text);
  }
  container.addEventListener("compositionstart", (event) => {
    if (event.target !== textarea) return;
    clearCompositionEnd();
    flushBefore();
    clearKeys();
    composing = true;
  }, options);
  container.addEventListener("compositionend", (event) => {
    if (event.target !== textarea) return;
    clearCompositionEnd();
    composing = false;
    // Safari can deliver a second input event for the same IME commit.
    compositionEnd = window.setTimeout(() => { compositionEnd = undefined; }, 0);
  }, options);
  container.addEventListener("blur", (event) => {
    if (event.target !== textarea) return;
    composing = false;
    clearCompositionEnd();
    clearKeys();
  }, options);

  function keyDown(event: KeyboardEvent) {
    if (event.target !== textarea || composing) return;
    if (compositionEnd !== undefined || (event.keyCode !== 229 && event.key !== "Process")) {
      if (event.type === "keydown") flushBefore();
      return;
    }
    event.stopImmediatePropagation();
    if (event.type !== "keydown" || event.isComposing || down.length >= 16) return;
    const key = printable(event);
    if (lastNative && performance.now() - lastNative.at > duplicateWindowMs)
      lastNative = undefined;
    const native = !!key && lastNative?.text === key;
    if (native) lastNative = undefined;
    down.push({ key, native });
  }
  container.addEventListener("keydown", keyDown, options);
  container.addEventListener("keypress", keyDown, options);
  container.addEventListener("keyup", (event) => {
    if (event.target !== textarea || composing || compositionEnd !== undefined ||
        event.isComposing || ["Shift", "Alt", "AltGraph", "Control", "Meta", "CapsLock"].includes(event.key)) return;
    const text = printable(event);
    let index = text ? down.findIndex((key) => key.key === text) : -1;
    if (index < 0) index = down.findIndex((key) => !key.key);
    if (index < 0 && down.length === 1 && !text) index = 0;
    const key = index >= 0 ? down.splice(index, 1)[0] : undefined;
    const previous = lastNative;
    lastNative = undefined;
    if (!key || key.native || event.ctrlKey || event.altKey || event.metaKey) return;
    key.key = text || key.key;
    if (!key.key || (previous && previous.text === key.key &&
        performance.now() - previous.at <= duplicateWindowMs)) return;
    pending.set(key, window.setTimeout(() => {
      pending.delete(key);
      if (key.native) return;
      textarea.value = "";
      send(key.key);
    }, 0));
  }, options);

  function typedText(event: InputEvent) {
    if (event.inputType === "deleteContentBackward") return "\x7f";
    if (event.inputType !== "insertText" || !event.data || /[\r\n]/.test(event.data)) return "";
    return event.data;
  }
  container.addEventListener("beforeinput", (event) => {
    if (event.target !== textarea || composing || compositionEnd !== undefined ||
        event.isComposing || !event.cancelable) return;
    const text = typedText(event);
    if (!text) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    nativeText(text);
  }, options);
  container.addEventListener("input", (e) => {
    const event = e as InputEvent;
    if (event.target !== textarea || composing || event.isComposing) return;
    if (compositionEnd !== undefined) {
      if (event.inputType === "insertText" || event.inputType === "insertFromComposition")
        event.stopImmediatePropagation();
      return;
    }
    const text = event.inputType === "insertLineBreak" || event.inputType === "insertParagraph"
      ? "\r" : typedText(event);
    if (!text) return;
    event.stopImmediatePropagation();
    nativeText(text);
  }, options);
  return () => {
    controller.abort();
    clearCompositionEnd();
    clearKeys();
  };
}

const inactiveSessions = new Set(["closed", "exited", "lost", "failed"]);
export function isActiveSession(s: SessionInfo) {
  return !inactiveSessions.has(s.state || s.status || "");
}

type View = {
  session: SessionInfo;
  term: Terminal;
  fit: FitAddon;
  search: SearchAddon;
  touch: TerminalTouchSelection;
  container: HTMLElement;
  holder: HTMLElement;
  tab: HTMLElement;
  ws?: WebSocket;
  requestControl: boolean;
  sentCols?: number;
  sentRows?: number;
  disposeDirectInput?: () => void;
  cursor: number;
  writable: boolean;
  closed: boolean;
  attempt: number;
  timer?: ReturnType<typeof setTimeout>;
  observer: ResizeObserver;
  banner: HTMLElement;
  controlButton: HTMLButtonElement;
  pendingBytes: number;
};
function fontSize() {
  try {
    return Math.max(
      10,
      Math.min(24, Number(localStorage.getItem("cloudssh-go-font")) || 13),
    );
  } catch {
    return 13;
  }
}
function confirmPaste() {
  try {
    return localStorage.getItem("cloudssh-go-paste-confirm") !== "off";
  } catch {
    return true;
  }
}
function terminalTheme() {
  const light = document.documentElement.dataset.effectiveTheme === "light";
  return light
    ? {
        background: "#fafcf8",
        foreground: "#17221b",
        cursor: "#387a20",
        selectionBackground: "#a8d48b88",
        black: "#24352b",
        green: "#3b7b25",
        brightGreen: "#4a9433",
      }
    : {
        background: "#0c1012",
        foreground: "#d4e1d7",
        cursor: "#8bdc65",
        selectionBackground: "#77bb6644",
        black: "#151f22",
        green: "#8bdc65",
        brightGreen: "#b1ed94",
        blue: "#7baad5",
        brightBlue: "#95c4ed",
      };
}
function decodeBase64(s: string) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export class TerminalWorkspace {
  readonly tabs = el("div", "terminal-tabs");
  readonly area = el("div", "terminal-area");
  readonly toolbar = el("div", "terminal-toolbar");
  readonly mobile = el("div", "mobile-keys");
  private views = new Map<string, View>();
  private sessionTabs = new Map<string, { tab: HTMLElement; session: SessionInfo }>();
  private ended = new Set<string>();
  private activeID = "";
  private secondaryID = "";
  private split = "";
  private ctrl = false;
  private alt = false;
  private fitFrame?: number;
  private listeners = new AbortController();
  private empty: HTMLElement;
  private label = el("span", "terminal-label");
  private controlHost = el("span", "terminal-controls");
  onSessionsChanged: () => void = () => {};
  onSessionEnded: () => void = () => {};
  constructor(
    private root: HTMLElement,
    private getHostName: (id: string) => string,
    private newHost: () => void,
  ) {
    const tabBar = el("div", "tabbar");
    const newTab = button("+", newHost, "new-tab");
    newTab.setAttribute("aria-label",newTab.title=t("newSession"));
    tabBar.append(this.tabs,newTab);
    this.toolbar.append(
      this.label,
      this.controlHost,
      button("⌕", () => this.find(), "icon-button"),
    );
    this.toolbar.lastElementChild!.setAttribute("title", t("history"));
    const layout = el("div", "toolbar-layout");
    layout.append(
      button("◫", () => this.setSplit("horizontal"), "icon-button"),
      button("⬒", () => this.setSplit("vertical"), "icon-button"),
      button("⛶", () => this.fullscreen(), "icon-button"),
    );
    layout.children[0].setAttribute("title", t("splitH"));
    layout.children[1].setAttribute("title", t("splitV"));
    layout.children[2].setAttribute("title", t("fullscreen"));
    this.toolbar.append(layout);
    this.empty = el("div", "terminal-empty");
    this.area.append(this.empty);
    this.tabs.dataset.placeholder=t("workspace");
    this.tabs.setAttribute("aria-label", t("sessions"));
    this.root.append(tabBar, this.toolbar, this.area, this.mobile);
    this.buildKeys();
    const { signal } = this.listeners;
    window.addEventListener("online", () => {
      for (const v of this.views.values())
        if (v.ws?.readyState !== WebSocket.OPEN) this.attach(v);
    }, { signal });
    // app.ts already updates the layout and calls resizeAll on viewport changes.
    window.addEventListener("resize", () => this.resizeAll(), { signal });
    document.addEventListener("keydown", (e) => {
      if (
        (e.ctrlKey || e.metaKey) &&
        e.shiftKey &&
        e.key.toLowerCase() === "f"
      ) {
        e.preventDefault();
        void this.find();
      }
    }, { signal });
  }
  get active() {
    return this.views.get(this.activeID);
  }
  get activeSession() {
    return this.active?.session;
  }
  hasSession(id: string) {
    return this.views.has(id);
  }
  private buildKeys() {
    this.mobile.replaceChildren();
    const keys: [string, string][] = [
      ["ESC", "\x1b"],
      ["TAB", "\t"],
      ["↑", "\x1b[A"],
      ["↓", "\x1b[B"],
      ["←", "\x1b[D"],
      ["→", "\x1b[C"],
      ["^C", "\x03"],
      ["^D", "\x04"],
      ["^Z", "\x1a"],
    ];
    const ctrl = button(
      "CTRL",
      () => {
        this.ctrl = !this.ctrl;
        ctrl.classList.toggle("active", this.ctrl);
        this.active?.term.focus();
      },
      "key",
    );
    const alt = button(
      "ALT",
      () => {
        this.alt = !this.alt;
        alt.classList.toggle("active", this.alt);
        this.active?.term.focus();
      },
      "key",
    );
    this.mobile.append(ctrl, alt);
    for (const [label, data] of keys)
      this.mobile.append(
        button(
          label,
          () => {
            void this.write(data, false);
            this.active?.term.focus();
          },
          "key",
        ),
      );
    this.mobile.append(
      button(t("paste"), () => this.paste(), "key"),
      button(t("copy"), () => this.copy(), "key"),
      button(
        t("selection"),
        () => {
          const v = this.active;
          if (v) v.touch.setEnabled(!v.touch.enabled);
        },
        "key",
      ),
    );
    if (isAppleTouchDevice(navigator)) {
      this.mobile.append(
        button(t("nativeTerminalInput"), () => this.nativeInput(), "key"),
      );
    }
    try {
      const custom = JSON.parse(
        localStorage.getItem("cloudssh-go-custom-keys") || "[]",
      );
      if (Array.isArray(custom))
        for (const key of custom.slice(0, 16))
          if (typeof key.label === "string" && typeof key.value === "string")
            this.mobile.append(
              button(
                key.label.slice(0, 20),
                () => this.write(key.value.slice(0, 1024), false),
                "key",
              ),
            );
    } catch {}
  }
  refreshPreferences() {
    for (const v of this.views.values()) {
      v.term.options.fontSize = fontSize();
      v.term.options.theme = terminalTheme();
    }
    this.buildKeys();
    this.resizeAll();
  }
  syncSessions(sessions: SessionInfo[]) {
    const current = new Set<string>();
    for (const session of sessions) {
      if (!session.id || !isActiveSession(session) || this.ended.has(session.id)) continue;
      current.add(session.id);
      this.ensureTab(session);
    }
    for (const id of this.sessionTabs.keys()) {
      if (!current.has(id)) this.removeSession(id);
    }
  }
  private tabTitle(session: SessionInfo) {
    return session.name && session.name !== "Terminal"
      ? session.name
      : this.getHostName(session.host_id);
  }
  private ensureTab(session: SessionInfo): HTMLElement {
    const id = session.id;
    const existing = this.sessionTabs.get(id);
    if (existing) {
      Object.assign(existing.session, session);
      existing.tab.querySelector(".tab-name")!.textContent =
        this.tabTitle(existing.session);
      existing.tab.querySelector(".status-dot")!.classList.toggle(
        "online", (existing.session.state || existing.session.status) === "connected",
      );
      return existing.tab;
    }
    const tab = el("div", "terminal-tab");
    tab.draggable = true;
    tab.dataset.id = id;
    const name = this.tabTitle(session);
    const tabName = button(name, () => this.open(this.sessionTabs.get(id)!.session), "tab-name");
    const close = button("×", () => this.endSession(id), "tab-close");
    close.title = t("terminate");
    close.setAttribute("aria-label", t("terminate"));
    const dot = el("span", "status-dot");
    dot.classList.toggle("online", (session.state || session.status) === "connected");
    tab.append(dot, tabName, close);
    tabName.addEventListener("dblclick", async () => {
      try {
        const value = (await promptValue(t("rename"), tabName.textContent || ""))?.trim();
        if (!value) return;
        await api.control(id, "rename", { name: value });
        const entry = this.sessionTabs.get(id);
        if (entry) {
          entry.session.name = value;
          tabName.textContent = value;
        }
        const view = this.views.get(id);
        if (view) view.session.name = value;
        this.renderControls();
      } catch (e) { showError(e); }
    });
    tab.addEventListener("dragstart", (e) => e.dataTransfer?.setData("text/plain", id));
    tab.addEventListener("dragover", (e) => e.preventDefault());
    tab.addEventListener("drop", (e) => {
      e.preventDefault();
      const moving = this.sessionTabs.get(e.dataTransfer?.getData("text/plain") || "");
      if (moving) this.tabs.insertBefore(moving.tab, tab);
    });
    this.sessionTabs.set(id, { tab, session: { ...session } });
    this.tabs.append(tab);
    return tab;
  }
  private removeSession(id: string) {
    this.hide(id);
    this.sessionTabs.get(id)?.tab.remove();
    this.sessionTabs.delete(id);
  }
  private endedSession(id: string) {
    this.ended.add(id);
    this.removeSession(id);
    this.onSessionEnded();
  }
  async endSession(id: string) {
    const s = this.sessionTabs.get(id)?.session;
    if (!s) return;
    if (!(await confirmAction({
      title: `${t("terminate")} · ${this.tabTitle(s)}`,
      message: t(s.tmux ? "terminateTmuxConfirm" : "disconnectConfirm"),
      confirmText: t("terminate"),
      variant: "danger",
    }))) return;
    if (!this.sessionTabs.has(id)) return;
    const view = this.views.get(id);
    // WebSocket input leases are tied to the connection, not the HTTP session.
    if (view?.writable && this.send(view, { type: "control", action: "close" })) return;
    await api.control(id, "close");
    this.endedSession(id);
  }
  async open(session: SessionInfo, requestControl = false) {
    const id = session.id || session.session_id!;
    session.id = id;
    if (!id || !isActiveSession(session) || this.ended.has(id)) return;
    const existing = this.views.get(id);
    if (existing) {
      this.activate(id);
      if (requestControl && !existing.writable) {
        existing.requestControl = true;
        if (existing.ws?.readyState === WebSocket.OPEN) this.claim(existing);
        else this.attach(existing);
      }
      return;
    }
    const holder = el("section", "terminal-pane");
    holder.dataset.session = id;
    const banner = el("div", "terminal-banner", t("observe"));
    const container = el("div", "xterm-container");
    holder.append(banner, container);
    const tab = this.ensureTab(session);
    this.area.append(holder);
    const term = new Terminal({
      allowProposedApi: false,
      allowTransparency: false,
      convertEol: false,
      fontFamily:
        '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: fontSize(),
      lineHeight: 1.2,
      cursorBlink: true,
      scrollback: 5000,
      theme: terminalTheme(),
      disableStdin: false,
      screenReaderMode: false,
      linkHandler: {
        activate: () => {
          notify(t("external"));
        },
      },
    });
    const fit = new FitAddon();
    const search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.open(container);
    // No OSC 52 clipboard bridge and no command/link auto-execution. xterm only renders untrusted output.
    term.parser.registerOscHandler(52, () => true);
    const touch = new TerminalTouchSelection(
      term,
      container,
      () => {},
      () => notify(t("notice")),
    );
    const controlButton = button(
      t("takeover"),
      () => this.takeover(),
      "primary compact",
    );
    const observer = new ResizeObserver(() => this.resizeAll());
    observer.observe(container);
    const view: View = {
      requestControl,
      session,
      term,
      fit,
      search,
      touch,
      container,
      holder,
      tab,
      cursor: 0,
      writable: false,
      closed: false,
      attempt: 0,
      observer,
      banner,
      controlButton,
      pendingBytes: 0,
    };
    if (term.textarea && isAppleTouchDevice(navigator)) {
      view.disposeDirectInput = installDirectInput(
        container, term.textarea, (text) => term.input(text, true),
      );
    }
    this.views.set(id, view);
    term.onData((data) => {
      if (this.activeID !== id) this.activate(id);
      void this.write(data);
    });
    term.onBinary((data) => {
      if (!view.writable) return;
      const bytes = Uint8Array.from(data, (c) => c.charCodeAt(0));
      this.send(view, {
        type: "input",
        data_base64: btoa(String.fromCharCode(...bytes)),
      });
    });
    holder.addEventListener("pointerdown", () => {
      if (this.activeID !== id) this.activate(id);
    });
    this.empty.hidden = true;
    this.activate(id);
    this.attach(view);
    this.onSessionsChanged();
  }
  activate(id: string) {
    if (!this.views.has(id)) return;
    if (this.split && this.activeID && this.activeID !== id)
      this.secondaryID = this.activeID;
    this.activeID = id;
    const tab = this.views.get(id)!.tab;
    const x = tab.getBoundingClientRect();
    const bar = this.tabs.getBoundingClientRect();
    if (x.left < bar.left) this.tabs.scrollLeft += x.left - bar.left;
    else if (x.right > bar.right) this.tabs.scrollLeft += x.right - bar.right;
    for (const [key, v] of this.views) {
      v.tab.classList.toggle("active", key === id);
      v.holder.classList.toggle("active", key === id);
      v.holder.hidden = key !== id && (!this.split || key !== this.secondaryID);
    }
    this.renderControls();
    this.resizeAll();
  }
  private renderControls() {
    const v = this.active;
    if (!v) {
      this.label.textContent = "";
      this.controlHost.replaceChildren();
      return;
    }
    this.label.textContent = `${this.tabTitle(v.session)} · ${v.writable ? t("connected") : t("observe")}`;
    v.controlButton.textContent = v.writable ? t("release") : t("takeover");
    v.controlButton.className = v.writable ? "compact" : "primary compact";
    this.controlHost.replaceChildren(
      v.controlButton,
      button("^C", () => this.interrupt(), "compact"),
      button("↻", () => this.recover(), "compact"),
      button("⋯", () => this.menu(), "compact"),
    );
  }
  private setBanner(v: View, text: string, warn = false) {
    v.banner.textContent = text;
    v.banner.classList.toggle("warning", warn);
    v.banner.hidden = !text;
  }
  private claim(v: View) {
    if (!v.requestControl || v.closed) return;
    // New connections and explicit recovery get a single attempt. A later
    // background reconnect must not take input back from another client.
    v.requestControl = false;
    if (!v.writable) this.send(v, { type: "control", action: "takeover" });
    if (this.active === v) v.term.focus();
  }
  private attach(v: View) {
    if (v.closed) return;
    if (v.timer) clearTimeout(v.timer);
    if (
      v.ws?.readyState === WebSocket.OPEN ||
      v.ws?.readyState === WebSocket.CONNECTING
    )
      return;
    this.setBanner(v, v.cursor ? t("reconnecting") : t("connecting"));
    const ws = new WebSocket(websocketURL(v.session.id, v.cursor));
    v.ws = ws;
    v.writable = false;
    v.sentCols = v.sentRows = undefined;
    this.renderControls();
    ws.onopen = () => {
      if (v.closed || v.ws !== ws) {
        ws.close();
        return;
      }
      v.attempt = 0;
      v.tab.classList.add("online");
      this.setBanner(v, t("observe"));
      this.claim(v);
    };
    ws.onmessage = (event) => {
      if (v.closed || v.ws !== ws) return;
      try {
        const frame = JSON.parse(String(event.data));
        this.frame(v, frame);
      } catch {
        this.setBanner(v, "Invalid WebSocket frame", true);
        ws.close(1002);
      }
    };
    ws.onerror = () => {};
    ws.onclose = (event) => {
      if (v.ws !== ws) return;
      v.tab.classList.remove("online");
      v.writable = false;
      if (v.closed) return;
      this.renderControls();
      if (
        ["lost", "closed", "exited"].includes(
          v.session.state || v.session.status || "",
        )
      ) {
        this.setBanner(
          v,
          t(v.session.state || v.session.status || "lost"),
          true,
        );
        return;
      }
      if ([1008, 4001, 4003, 4401, 4403].includes(event.code)) {
        this.setBanner(v, t("controlLost"), true);
        return;
      }
      this.setBanner(v, t("offline"), true);
      const delay =
        Math.min(30000, 700 * 2 ** Math.min(v.attempt++, 6)) *
        (0.8 + Math.random() * 0.4);
      v.timer = setTimeout(() => this.attach(v), delay);
    };
  }
  private frame(v: View, frame: any) {
    if (frame.type === "snapshot-clear") {
      v.term.reset();
      if (Number.isSafeInteger(frame.cursor)) v.cursor = frame.cursor;
      return;
    }
    if (frame.type === "output" || frame.type === "snapshot") {
      if (frame.type === "snapshot") v.term.reset();
      if (frame.gap || (frame.truncated && frame.gap === undefined))
        this.setBanner(v, t("historyGap"), true);
      const data = frame.data_base64
        ? decodeBase64(frame.data_base64)
        : String(frame.data || "");
      const length =
        typeof data === "string"
          ? new TextEncoder().encode(data).length
          : data.byteLength;
      v.pendingBytes += length;
      if (v.pendingBytes > 1024 * 1024) {
        v.pendingBytes -= length;
        this.setBanner(v, t("reconnecting"), true);
        v.ws?.close(1013, "slow display");
        return;
      }
      const source = v.ws;
      v.term.write(data, () => {
        v.pendingBytes -= length;
        if (v.closed || v.ws !== source) return;
        if (Number.isSafeInteger(frame.cursor))
          v.cursor = Math.max(v.cursor, frame.cursor);
        this.send(v, { type: "ack", cursor: v.cursor });
      });
    } else if (frame.type === "status" || frame.type === "control") {
      const wasWritable = v.writable;
      if (frame.session) Object.assign(v.session, frame.session);
      if (typeof frame.writable === "boolean") v.writable = frame.writable;
      if (frame.state) v.session.state = frame.state;
      if (frame.status) v.session.state = frame.status;
      if (frame.owner !== undefined) v.session.owner = frame.owner;
      const state = v.session.state || v.session.status || "";
      if (
        [
          "lost",
          "failed",
          "waiting_auth",
          "waiting_recovery",
          "reconnecting",
        ].includes(state)
      ) {
        v.writable = false;
        this.setBanner(v, frame.message || t(state), true);
      } else {
        this.setBanner(v, frame.message || (!v.writable ? t("observe") : ""));
      }
      this.renderControls();
      if (!wasWritable && v.writable) {
        // The banner change can alter the PTY height. Fit once before sending.
        v.sentCols = v.sentRows = undefined;
        this.resizeAll();
      }
      this.onSessionsChanged();
      if (
        ["closed", "exited"].includes(v.session.state || v.session.status || "")
      )
        this.endedSession(v.session.id);
    } else if (frame.type === "error") {
      this.setBanner(
        v,
        frame.message || frame.error?.message || t("error"),
        true,
      );
      if (
        /LEASE|OWNER|CONTROL|INPUT_LOCKED/.test(
          frame.code || frame.error?.code || "",
        )
      )
        v.writable = false;
      this.renderControls();
    }
  }
  private send(v: View | undefined, data: any) {
    if (v?.ws?.readyState === WebSocket.OPEN) {
      if (v.ws.bufferedAmount > 65536) {
        notify(t("reconnecting"), { variant: "warning" });
        return false;
      }
      v.ws.send(JSON.stringify(data));
      return true;
    }
    return false;
  }
  private sendResize(v: View) {
    if (!v.writable) return;
    const { cols, rows } = v.term;
    if (v.sentCols === cols && v.sentRows === rows) return;
    if (this.send(v, { type: "resize", cols, rows })) {
      v.sentCols = cols;
      v.sentRows = rows;
    }
  }
  resizeAll() {
    if (this.fitFrame !== undefined || this.listeners.signal.aborted) return;
    this.fitFrame = requestAnimationFrame(() => {
      this.fitFrame = undefined;
      for (const v of this.views.values())
        if (!v.holder.hidden && v.container.clientHeight > 0) {
          try {
            v.fit.fit();
            this.sendResize(v);
          } catch {}
        }
    });
  }
  async write(data: string, check = true) {
    const v = this.active;
    if (!v) return;
    if (!v.writable) {
      notify(t("controlRequired"));
      return;
    }
    if (
      check &&
      confirmPaste() &&
      (data.length > 512 || data.split("\n").length > 3)
    ) {
      const yes = await confirmAction({
        title: t("paste"),
        message: t("unsafePaste") + "\n\n" + data.slice(0, 2000),
        confirmText: t("run"),
      });
      if (!yes) return;
    }
    if (this.ctrl && data.length === 1) {
      const code = data.toUpperCase().charCodeAt(0);
      if (code >= 64 && code <= 95) data = String.fromCharCode(code - 64);
      this.ctrl = false;
      this.buildKeys();
    }
    if (this.alt) {
      data = "\x1b" + data;
      this.alt = false;
      this.buildKeys();
    }
    if (!this.send(v, { type: "input", data })) notify(t("offline"));
  }
  private nativeInput() {
    const v = this.active;
    if (!v) return;
    if (!v.writable) {
      notify(t("controlRequired"));
      return;
    }
    const d = dialog(t("nativeTerminalInput"));
    const field = el("input");
    field.type = "text";
    field.autocomplete = "off";
    field.autocapitalize = "off";
    field.spellcheck = false;
    field.setAttribute("aria-label", t("nativeTerminalInput"));
    d.body.append(field, el("p", "muted", t("nativeTerminalInputHint")));
    d.footer.append(
      button(t("cancel"), () => d.close()),
      button(t("nativeTerminalSend"), () => {
        if (this.active !== v || !v.writable || !field.value) return;
        const text = field.value;
        field.value = "";
        d.close();
        void this.write(text);
      }, "primary"),
    );
    field.focus();
  }
  async takeover() {
    const v = this.active;
    if (!v) return;
    if (
      !this.send(v, {
        type: "control",
        action: v.writable ? "release" : "takeover",
      })
    ) {
      notify(t("offline"));
      return;
    }
    v.term.focus();
  }
  async interrupt() {
    const v = this.active;
    if (!v) return;
    if (!v.writable) {
      notify(t("controlRequired"));
      return;
    }
    if (!this.send(v, { type: "control", action: "interrupt" }))
      notify(t("offline"));
  }
  async recover() {
    const v = this.active;
    if (!v) return;
    try {
      if (this.send(v, { type: "control", action: "recover" })) return;
      const result = await api.control(v.session.id, "reconnect");
      if (v.closed) return;
      if (result?.data || result?.data_base64)
        this.frame(v, { type: "snapshot", ...result });
      v.requestControl = true;
      if (v.ws?.readyState === WebSocket.OPEN) this.claim(v);
      else this.attach(v);
      this.onSessionsChanged();
    } catch (e) {
      showError(e);
    }
  }
  private async menu() {
    const v = this.active;
    if (!v) return;
    const d = dialog(this.tabTitle(v.session));
    const list = el("div", "menu-list");
    list.append(
      button(t("recover"), async () => {
        d.close();
        if (!this.send(v, { type: "control", action: "snapshot" }))
          notify(t("offline"));
      }),
      button(t("rename"), async () => {
        d.close();
        const name = await promptValue(t("rename"), v.session.name || "");
        if (name) {
          await api.control(v.session.id, "rename", { name });
          v.session.name = name;
          v.tab.querySelector(".tab-name")!.textContent = name;
          this.renderControls();
        }
      }),
      button(t("splitH"), () => {
        d.close();
        this.setSplit("horizontal");
      }),
      button(t("splitV"), () => {
        d.close();
        this.setSplit("vertical");
      }),
      button(t("unsplit"), () => {
        d.close();
        this.split = "";
        this.area.dataset.split = "";
        this.activate(v.session.id);
      }),
      button(t("copyId"), async () => {
        notify(
          (await copyTextToClipboard(v.session.id))
            ? t("copied")
            : t("copyFailed"),
        );
      }),
      button(t("hide"), () => {
        d.close();
        this.hide(v.session.id);
      }),
      button(t("terminate"), async () => {
        d.close();
        await this.endSession(v.session.id);
      }, "danger"),
    );
    d.body.append(list);
  }
  private setSplit(direction: string) {
    if (this.views.size < 2 && direction) {
      notify(t("newSession"));
      return;
    }
    this.split = this.split === direction ? "" : direction;
    if (this.split && !this.secondaryID)
      this.secondaryID =
        [...this.views.keys()].find((id) => id !== this.activeID) || "";
    this.area.dataset.split = this.split;
    this.activate(this.activeID);
  }
  hide(id: string) {
    const v = this.views.get(id);
    if (!v) return;
    v.closed = true;
    clearTimeout(v.timer);
    v.ws?.close(1000, "hide view");
    v.observer.disconnect();
    v.disposeDirectInput?.();
    v.touch.dispose();
    v.term.dispose();
    v.tab.classList.remove("active", "online");
    v.holder.remove();
    this.views.delete(id);
    if (this.secondaryID === id) this.secondaryID = "";
    if (this.views.size < 2) {
      this.split = "";
      this.area.dataset.split = "";
    }
    if (this.activeID === id) this.activeID = [...this.views.keys()].at(-1) || "";
    if (this.activeID) this.activate(this.activeID);
    else {
      this.empty.hidden = false;
      this.renderControls();
    }
    this.onSessionsChanged();
  }
  dispose() {
    this.listeners.abort();
    if (this.fitFrame !== undefined) cancelAnimationFrame(this.fitFrame);
    for (const id of [...this.sessionTabs.keys()]) this.removeSession(id);
  }
  async find() {
    const v = this.active;
    if (!v) return;
    const value = await promptValue(t("history"));
    if (value && !v.search.findNext(value, { caseSensitive: false }))
      notify(t("noMatch"));
  }
  async copy() {
    const text = this.active?.term.getSelection();
    if (text)
      notify((await copyTextToClipboard(text)) ? t("copied") : t("copyFailed"));
    else notify(t("selection"));
  }
  async paste() {
    let value = "";
    try {
      value = await navigator.clipboard.readText();
    } catch {}
    const text = await promptValue(t("paste"), value, true);
    if (text !== null) await this.write(text);
  }
  async fullscreen() {
    if (document.fullscreenElement) await document.exitFullscreen();
    else await this.root.requestFullscreen?.();
    this.resizeAll();
  }
}
