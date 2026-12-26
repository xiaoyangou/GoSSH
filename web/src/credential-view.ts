import { api } from "./api";
import { t } from "./i18n";
import { button, dialog, el, notify } from "./ui";

// Display one saved field outside the editing form. Never bind this value to
// the host model, the clipboard, a form submission or browser storage.
export function installCredentialView(d: ReturnType<typeof dialog>, hostID: string) {
  const preview = el("textarea", "code-input stored-credential");
  preview.readOnly = true;
  preview.autocomplete = "off";
  preview.autocapitalize = "off";
  preview.spellcheck = false;
  preview.setAttribute("translate", "no");
  const hint = el("p", "muted", t("viewCredentialHint"));
  const dismiss = button(t("hideStoredCredential"), hide);
  const lifetime = new AbortController();
  let current: AbortController | undefined;
  let timeout: ReturnType<typeof setTimeout> | undefined;

  function hide() {
    current?.abort();
    current = undefined;
    clearTimeout(timeout);
    preview.value = "";
    preview.hidden = hint.hidden = dismiss.hidden = true;
  }

  async function reveal(kind: "password" | "private_key") {
    hide();
    if (document.hidden || !d.el.open) return;
    const request = new AbortController();
    current = request;
    dismiss.hidden = false;
    try {
      const result = await api.revealHostCredential(hostID, kind, request.signal);
      if (current !== request || !d.el.open || document.hidden) return;
      if (!result.value) {
        hide();
        notify(t("noStoredCredential"));
        return;
      }
      preview.setAttribute("aria-label", t(kind === "password" ? "password" : "privateKey"));
      preview.rows = kind === "password" ? 2 : 7;
      preview.value = result.value;
      preview.hidden = hint.hidden = false;
      timeout = setTimeout(hide, 30_000);
      preview.scrollIntoView({ block: "nearest" });
    } catch (error) {
      if (request.signal.aborted) return;
      hide();
      throw error;
    }
  }

  hide();
  const actions = el("div", "actions");
  actions.append(
    button(t("revealStoredPassword"), () => reveal("password")),
    button(t("revealStoredPrivateKey"), () => reveal("private_key")),
    dismiss,
  );
  d.body.append(actions, hint, preview);
  const { signal } = lifetime;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) hide();
  }, { signal });
  window.addEventListener("pagehide", hide, { signal });
  d.el.addEventListener("close", () => {
    hide();
    lifetime.abort();
  }, { once: true });
  return hide;
}
