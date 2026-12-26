import { t } from "./i18n";
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls = "",
  text?: string,
): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
export function button(
  label: string,
  fn: () => unknown,
  cls = "",
): HTMLButtonElement {
  const b = el("button", cls, label);
  b.type = "button";
  b.addEventListener("click", () => {
    try {
      const result = fn();
      if (result instanceof Promise) {
        const disabled = b.disabled;
        b.disabled = true;
        result.catch(showError).finally(() => {
          b.disabled = disabled;
        });
      }
    } catch (e) {
      showError(e);
    }
  });
  return b;
}
export function field(label: string, input: HTMLElement) {
  const l = el("label", "field");
  l.append(el("span", "field-label", label), input);
  return l;
}
export function input(value = "", type = "text", placeholder = "") {
  const n = el("input");
  n.type = type;
  n.value = value;
  n.placeholder = placeholder;
  return n;
}
export function select(options: [string, string][], value = "") {
  const n = el("select");
  for (const [v, label] of options) {
    const o = el("option", "", label);
    o.value = v;
    n.append(o);
  }
  n.value = value;
  return n;
}
export function checkbox(label: string, checked = false) {
  const n = input("", "checkbox");
  n.checked = checked;
  const l = el("label", "check");
  l.append(n, el("span", "", label));
  return { el: l, input: n };
}
export function notify(message: string, options: { variant?: string } = {}) {
  const n = el("div", `toast ${options.variant || ""}`, message);
  document.querySelector("#notifications")?.append(n);
  setTimeout(() => n.remove(), 6500);
}
export function showError(e: unknown) {
  console.error(
    "GoSSH request failed:",
    e instanceof Error ? e.name : "error",
  );
  notify(e instanceof Error ? e.message : String(e), { variant: "danger" });
}
export function dialog(title: string, wide = false) {
  const d = el("dialog", `dialog ${wide ? "wide" : ""}`);
  const header = el("header", "dialog-header");
  header.append(
    el("h2", "", title),
    button("×", () => d.close(), "icon-button"),
  );
  const body = el("div", "dialog-body");
  const footer = el("footer", "dialog-footer");
  d.append(header, body, footer);
  document.body.append(d);
  d.addEventListener("close", () => d.remove(), { once: true });
  d.showModal();
  return { el: d, body, footer, close: () => d.close() };
}
export async function confirmAction(opts: {
  title: string;
  message: string;
  confirmText?: string;
  cancelText?: string;
  variant?: string;
}): Promise<boolean> {
  return new Promise((resolve) => {
    const d = dialog(opts.title);
    d.body.append(el("p", "prose", opts.message));
    let yes = false;
    d.footer.append(
      button(opts.cancelText || t("cancel"), () => d.close()),
      button(
        opts.confirmText || t("finish"),
        () => {
          yes = true;
          d.close();
        },
        opts.variant === "danger" ? "danger" : "primary",
      ),
    );
    d.el.addEventListener("close", () => resolve(yes), { once: true });
  });
}
export async function promptValue(
  title: string,
  value = "",
  multiline = false,
): Promise<string | null> {
  return new Promise((resolve) => {
    const d = dialog(title);
    const f = multiline ? el("textarea") : input();
    f.value = value;
    d.body.append(f);
    let result: string | null = null;
    d.footer.append(
      button(t("cancel"), () => d.close()),
      button(
        t("save"),
        () => {
          result = f.value;
          d.close();
        },
        "primary",
      ),
    );
    d.el.addEventListener("close", () => resolve(result), { once: true });
    f.focus();
  });
}
export function bytes(n: number) {
  if (!Number.isFinite(n)) return "—";
  if (n < 1024) return `${n} B`;
  const i = Math.min(3, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(1)} ${["B", "KiB", "MiB", "GiB"][i]}`;
}
export function when(value: any) {
  if (!value) return "—";
  const d = new Date(
    typeof value === "number" ? (value < 1e12 ? value * 1000 : value) : value,
  );
  return Number.isFinite(d.getTime()) ? d.toLocaleString() : String(value);
}
export function basename(path: string) {
  return path.replace(/\/$/, "").split("/").pop() || "/";
}
export function joinPath(path: string, name: string) {
  return (path === "/" ? "" : path.replace(/\/$/, "")) + "/" + name;
}
export function parentPath(path: string) {
  return path.replace(/\/$/, "").split("/").slice(0, -1).join("/") || "/";
}
export function listData(data: any, key: string) {
  return Array.isArray(data)
    ? data
    : Array.isArray(data?.[key])
      ? data[key]
      : [];
}
export function badge(status: string) {
  return el("span", `badge ${status}`, t(status) || status);
}
