import { api, getCSRF } from "./api";
import { t } from "./i18n";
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
  basename,
  joinPath,
  parentPath,
  listData,
} from "./ui";
import { openRemoteEditor, RemoteEditorHandle } from "./upstream/code-editor";
import {
  decodeEditorContent,
  encodeEditorContent,
  isEditorSizeAllowed,
} from "./upstream/editor-content";

interface FileEntry {
  name: string;
  size: number;
  mode: any;
  mtime: any;
  is_dir: boolean;
  is_symlink?: boolean;
  symlink?: boolean;
  [k: string]: any;
}
type Upload = {
  file: File;
  host_id: string;
  path: string;
  ticket?: any;
  sha256?: string;
  state: string;
  row: HTMLElement;
  progress: HTMLProgressElement;
  detail: HTMLElement;
  xhr?: XMLHttpRequest;
  worker?: Worker;
  started: number;
  cancelled: boolean;
  processing?: boolean;
  abortHash?: () => void;
};

export class FileWorkspace {
  private panes: FilePane[] = [];
  private uploads: Upload[] = [];
  private running = 0;
  private transferList = el("div", "transfer-list");
  private root: HTMLElement;
  constructor(
    root: HTMLElement,
    public getHosts: () => any[],
    private onChange: () => void,
  ) {
    this.root = root;
    const header = el("header", "page-header");
    header.append(el("div", "", t("files")));
    const tools = el("div", "actions");
    tools.append(
      button(t("resume"), () => this.resumeDialog()),
      button(t("refresh"), () =>
        Promise.all(this.panes.map((p) => p.reload())),
      ),
    );
    header.append(tools);
    const columns = el("div", "file-columns");
    this.panes = [new FilePane(this, 0), new FilePane(this, 1)];
    columns.append(...this.panes.map((p) => p.root));
    const transfers = el("section", "transfer-panel");
    transfers.append(
      el("h3", "", t("transfer")),
      el("p", "muted", t("uploadHint")),
      this.transferList,
    );
    root.append(header, columns, transfers);
  }
  updateHosts() {
    this.panes.forEach((p) => p.updateHosts());
  }
  async show(host_id?: string) {
    this.updateHosts();
    if (host_id) this.panes[0].setHost(host_id);
    await Promise.all(this.panes.filter((p) => p.host).map((p) => p.reload()));
  }
  other(index: number) {
    return this.panes[index === 0 ? 1 : 0];
  }
  hasActiveUploads() {
    return this.uploads.some((job) => job.processing || job.state === "queued");
  }
  resumeUpload(ticketID: string) {
    return this.resumeDialog(ticketID);
  }
  async download(host_id: string, path: string) {
    const result = await api.fs("transfer", {
      action: "download",
      host_id,
      path,
    });
    if (!result.url) throw new Error("No download URL returned");
    const url = new URL(result.url, location.href);
    if (url.origin !== location.origin)
      throw new Error("Unexpected download origin");
    const a = el("a");
    a.href = url.href;
    a.rel = "noreferrer";
    a.download = basename(path);
    a.target = "_blank";
    document.body.append(a);
    a.click();
    a.remove();
  }
  async upload(host_id: string, path: string, file: File, ticket?: any) {
    const row = el("div", "transfer-row");
    const title = el("div", "transfer-title", file.name);
    const progress = el("progress");
    progress.max = file.size || 1;
    progress.value = 0;
    const detail = el("div", "muted", t("waiting"));
    const actions = el("div", "actions");
    const job: Upload = {
      host_id,
      path,
      file,
      ticket,
      state: "queued",
      row,
      progress,
      detail,
      started: performance.now(),
      cancelled: false,
    };
    this.uploads.push(job);
    actions.append(
      button(t("pause"), () => {
        job.xhr?.abort();
        job.abortHash?.();
        job.state = "paused";
        detail.textContent = t("pause");
      }),
      button(t("resume"), () => this.runUpload(job)),
      button(t("cancel"), async () => {
        job.cancelled = true;
        job.abortHash?.();
        job.xhr?.abort();
        job.state = "cancelled";
        if (job.ticket)
          await api.fs("transfer", {
            action: "cancel",
            ticket_id: job.ticket.ticket_id || job.ticket.id,
          });
        detail.textContent = t("cancelled");
      }),
    );
    row.append(title, progress, detail, actions);
    this.transferList.prepend(row);
    await this.runUpload(job);
  }
  private async hash(job: Upload): Promise<string> {
    return new Promise((resolve, reject) => {
      const worker = new Worker("/hasher.js", { type: "module" });
      job.worker = worker;
      job.abortHash = () => {
        worker.terminate();
        job.worker = undefined;
        job.abortHash = undefined;
        reject(new DOMException("Paused", "AbortError"));
      };
      worker.onmessage = (e) => {
        if (e.data.sha256) {
          worker.terminate();
          job.worker = undefined;
          job.abortHash = undefined;
          resolve(e.data.sha256);
        } else if (e.data.error) {
          worker.terminate();
          reject(new Error(e.data.error));
        } else {
          job.progress.value = e.data.progress;
          job.detail.textContent = `SHA-256 · ${bytes(e.data.progress)} / ${bytes(job.file.size)}`;
        }
      };
      worker.onerror = (e) => {
        worker.terminate();
        reject(new Error(e.message));
      };
      worker.postMessage({ file: job.file });
    });
  }
  private async runUpload(job: Upload) {
    if (job.cancelled || job.state === "succeeded" || job.processing) return;
    if (this.running >= 1) {
      job.state = "queued";
      job.detail.textContent = t("waiting");
      return;
    }
    this.running++;
    job.processing = true;
    try {
      if (!job.sha256) {
        job.state = "hashing";
        job.sha256 = await this.hash(job);
      }
      if (job.cancelled) return;
      const ticket = job.ticket
        ? await api.fs("transfer", {
            action: "resume",
            ticket_id: job.ticket.ticket_id || job.ticket.id,
            size: job.file.size,
            sha256: job.sha256,
          })
        : await api.fs("transfer", {
            action: "upload",
            host_id: job.host_id,
            path: job.path,
            size: job.file.size,
            sha256: job.sha256,
          });
      job.ticket = ticket;
      job.state = "uploading";
      job.started = performance.now();
      const offset = Number(ticket.offset) || 0;
      if (offset < 0 || offset > job.file.size)
        throw new Error("Invalid upload offset");
      const url = new URL(ticket.url, location.href);
      if (url.origin !== location.origin)
        throw new Error("Unexpected upload origin");
      await new Promise<void>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        job.xhr = xhr;
        xhr.open(ticket.method || "PUT", url.href);
        xhr.withCredentials = true;
        xhr.setRequestHeader("Content-Type", "application/octet-stream");
        if (getCSRF()) xhr.setRequestHeader("X-CSRF-Token", getCSRF());
        xhr.setRequestHeader("Upload-Offset", String(offset));
        if (job.file.size > 0)
          xhr.setRequestHeader(
            "Content-Range",
            `bytes ${offset}-${job.file.size - 1}/${job.file.size}`,
          );
        xhr.upload.onprogress = (e) => {
          if (!e.lengthComputable) return;
          const total = offset + e.loaded;
          const speed =
            e.loaded / Math.max(0.1, (performance.now() - job.started) / 1000);
          job.progress.value = total;
          job.detail.textContent = `${bytes(total)} / ${bytes(job.file.size)} · ${bytes(speed)}/s · ${Math.max(0, Math.round((job.file.size - total) / speed))}s · ${ticket.ticket_id || ticket.id || ""}`;
        };
        xhr.onload = () => {
          job.xhr = undefined;
          if (xhr.status >= 200 && xhr.status < 300) {
            try {
              const result = JSON.parse(xhr.responseText || "{}");
              if (result.error)
                reject(new Error(result.error.message || "Upload failed"));
              else if (result.state !== "succeeded")
                reject(
                  new Error(
                    result.message ||
                      "Upload has not been verified and committed",
                  ),
                );
              else resolve();
            } catch {
              reject(new Error("Invalid upload completion response"));
            }
          } else {
            try {
              reject(
                new Error(
                  JSON.parse(xhr.responseText)?.error?.message ||
                    `HTTP ${xhr.status}`,
                ),
              );
            } catch {
              reject(new Error(`HTTP ${xhr.status}`));
            }
          }
        };
        xhr.onerror = () => {
          job.xhr = undefined;
          reject(new Error(t("offline")));
        };
        xhr.onabort = () => {
          job.xhr = undefined;
          reject(new DOMException("Paused", "AbortError"));
        };
        xhr.send(job.file.slice(offset));
      });
      job.state = "succeeded";
      job.progress.value = job.file.size;
      job.detail.textContent = `${t("succeeded")} · SHA-256 ${job.sha256}`;
      this.onChange();
      await Promise.all(
        this.panes.filter((p) => p.host === job.host_id).map((p) => p.reload()),
      );
    } catch (e) {
      if (job.cancelled) return;
      job.state = "paused";
      job.detail.textContent = `${e instanceof DOMException && e.name === "AbortError" ? t("pause") : e instanceof Error ? e.message : String(e)}${job.ticket ? " · ID " + (job.ticket.ticket_id || job.ticket.id) : ""}`;
    } finally {
      job.processing = false;
      this.running--;
      const queued = this.uploads.find(
        (item) =>
          item.state === "queued" && !item.cancelled && !item.processing,
      );
      if (queued) void this.runUpload(queued);
    }
  }
  private async resumeDialog(ticketID = "") {
    const d = dialog(t("resume"));
    const id = input(ticketID);
    const file = input("", "file");
    d.body.append(
      field("Ticket ID", id),
      field(t("upload"), file),
      el("p", "muted", t("uploadHint")),
    );
    d.footer.append(
      button(t("cancel"), () => d.close()),
      button(
        t("resume"),
        async () => {
          const f = file.files?.[0];
          if (!f || !id.value.trim()) return;
          const status = await api.fs("transfer", {
            action: "status",
            ticket_id: id.value.trim(),
          });
          d.close();
          await this.upload(status.host_id || "", status.path || "", f, {
            ...status,
            ticket_id: id.value.trim(),
          });
        },
        "primary",
      ),
    );
  }
  dispose() {
    for (const j of this.uploads) {
      j.cancelled = true;
      j.xhr?.abort();
      j.abortHash?.();
    }
  }
}

class FilePane {
  readonly root = el("section", "file-pane");
  host = "";
  path = "/";
  private hostSelect = select([]);
  private pathInput = input("/");
  private table = el("div", "file-table");
  private breadcrumbs = el("nav", "breadcrumbs");
  private status = el("p", "muted");
  private filter = input("", "search", t("filter"));
  private showHidden = checkbox(t("showHidden"));
  private sortSelect = select(
    [
      ["name", t("name")],
      ["size", t("size")],
      ["mtime", t("modified")],
    ],
    "name",
  );
  private entries: FileEntry[] = [];
  private selected = new Set<string>();
  private selectedCount = el("span", "muted");
  private currentOffset = 0;
  private previousOffsets: number[] = [];
  private nextOffset = 0;
  private more = false;
  private pagination = el("div", "file-pagination actions");
  private loadGeneration = 0;
  constructor(
    private parent: FileWorkspace,
    readonly index: number,
  ) {
    const head = el("div", "file-head");
    head.append(
      this.hostSelect,
      button("↻", () => this.reload(), "icon-button"),
    );
    this.hostSelect.setAttribute("aria-label", `${t("hosts")} ${index + 1}`);
    this.hostSelect.onchange = () => {
      this.host = this.hostSelect.value;
      this.path = "/";
      this.pathInput.value = "/";
      void this.reload().catch(showError);
    };
    const pathBar = el("form", "path-bar");
    this.pathInput.setAttribute("aria-label", t("path"));
    pathBar.append(
      button("↑", () => this.go(parentPath(this.path)), "icon-button"),
      this.pathInput,
    );
    pathBar.onsubmit = (e) => {
      e.preventDefault();
      void this.go(this.pathInput.value).catch(showError);
    };
    const filterbar = el("div", "file-filter");
    filterbar.append(this.filter, this.sortSelect, this.showHidden.el);
    this.filter.oninput = () => this.render();
    this.sortSelect.onchange = () => this.render();
    this.showHidden.input.onchange = () => this.render();
    const actions = el("div", "file-actions");
    const upload = input("", "file");
    upload.multiple = true;
    upload.hidden = true;
    upload.onchange = () => {
      if (this.host && upload.files)
        for (const f of [...upload.files])
          void this.parent.upload(this.host, joinPath(this.path, f.name), f);
      upload.value = "";
    };
    actions.append(
      button(t("upload"), () => upload.click()),
      button(t("newFolder"), () => this.mkdir()),
      button(t("newFile"), () => this.newFile()),
      button(t("download"), () => this.downloadSelected()),
      button(t("crossCopy"), () => this.copySelected()),
      button(t("delete"), () => this.removeSelected(), "danger quiet"),
      this.selectedCount,
      upload,
    );
    this.root.append(
      head,
      pathBar,
      this.breadcrumbs,
      filterbar,
      actions,
      this.table,
      this.status,
      this.pagination,
    );
    this.root.addEventListener("dragover", (e) => {
      if (e.dataTransfer?.types.includes("Files")) {
        e.preventDefault();
        this.root.classList.add("dragging");
      }
    });
    this.root.addEventListener("dragleave", () =>
      this.root.classList.remove("dragging"),
    );
    this.root.addEventListener("drop", (e) => {
      e.preventDefault();
      this.root.classList.remove("dragging");
      if (this.host && e.dataTransfer?.files)
        for (const f of [...e.dataTransfer.files])
          void this.parent.upload(this.host, joinPath(this.path, f.name), f);
    });
  }
  updateHosts() {
    const old = this.host;
    const hosts = this.parent.getHosts();
    this.hostSelect.replaceChildren();
    const empty = el("option", "", t("hosts"));
    empty.value = "";
    this.hostSelect.append(empty);
    for (const h of hosts) {
      const o = el("option", "", h.name);
      o.value = h.id;
      this.hostSelect.append(o);
    }
    this.hostSelect.value = old;
  }
  setHost(id: string) {
    this.host = id;
    this.hostSelect.value = id;
  }
  async go(path: string) {
    if (!path.startsWith("/")) throw new Error(t("path"));
    this.path = path;
    this.pathInput.value = path;
    await this.reload();
  }
  async reload(offset = 0, keepHistory = false) {
    const generation = ++this.loadGeneration;
    if (!keepHistory) this.previousOffsets = [];
    this.currentOffset = offset;
    if (!this.host) {
      this.table.replaceChildren(el("p", "empty-small", t("hosts")));
      return;
    }
    this.status.textContent = t("connecting");
    const requestedPath = this.path;
    const result = await api.fs("list", {
      host_id: this.host,
      path: requestedPath,
      limit: 500,
      hidden: true,
      offset,
    });
    if (generation !== this.loadGeneration) return;
    this.entries = listData(result, "entries");
    this.path = result.path || requestedPath;
    // A directory response must not overwrite a path the user is still typing.
    if (this.pathInput.value === requestedPath)
      this.pathInput.value = this.path;
    this.selected.clear();
    this.nextOffset = result.next_cursor || 0;
    this.more = !!result.truncated;
    this.render();
    this.status.textContent = `${this.entries.length ? offset + 1 : 0}–${offset + this.entries.length} · ${t("files")}`;
    const previous = button(t("previousPage"), async () => {
      const prior = this.previousOffsets.pop();
      if (prior !== undefined) await this.reload(prior, true);
    });
    previous.disabled = this.previousOffsets.length === 0;
    const next = button(t("nextPage"), async () => {
      this.previousOffsets.push(this.currentOffset);
      await this.reload(this.nextOffset, true);
    });
    next.disabled = !this.more;
    this.pagination.replaceChildren(previous, next);
  }
  private render() {
    this.table.replaceChildren();
    this.breadcrumbs.replaceChildren();
    this.breadcrumbs.append(button("/", () => this.go("/"), "crumb"));
    let current = "";
    for (const part of this.path.split("/").filter(Boolean)) {
      current += "/" + part;
      const p = current;
      this.breadcrumbs.append(
        el("span", "", "/"),
        button(part, () => this.go(p), "crumb"),
      );
    }
    const table = el("table");
    const thead = el("thead");
    const tr = el("tr");
    const all = input("", "checkbox");
    all.setAttribute("aria-label", t("all"));
    const allCell = el("th");
    allCell.append(all);
    tr.append(
      allCell,
      ...[t("name"), t("size"), t("modified"), ""].map((x) => el("th", "", x)),
    );
    thead.append(tr);
    table.append(thead);
    const body = el("tbody");
    const visible = this.entries
      .filter(
        (e) =>
          (this.showHidden.input.checked || !e.name.startsWith(".")) &&
          e.name.toLowerCase().includes(this.filter.value.toLowerCase()),
      )
      .sort(
        (a, b) =>
          Number(b.is_dir) - Number(a.is_dir) ||
          (this.sortSelect.value === "name"
            ? a.name.localeCompare(b.name)
            : this.sortSelect.value === "size"
              ? b.size - a.size
              : new Date(b.mtime).getTime() - new Date(a.mtime).getTime()),
      );
    all.onchange = () => {
      for (const f of visible)
        if (all.checked) this.selected.add(f.name);
        else this.selected.delete(f.name);
      this.render();
    };
    all.checked =
      visible.length > 0 && visible.every((f) => this.selected.has(f.name));
    for (const f of visible) {
      const row = el("tr", this.selected.has(f.name) ? "selected" : "");
      const cb = input("", "checkbox");
      cb.checked = this.selected.has(f.name);
      cb.setAttribute("aria-label", f.name);
      cb.onchange = () => {
        if (cb.checked) this.selected.add(f.name);
        else this.selected.delete(f.name);
        this.selectedCount.textContent = `${this.selected.size}`;
        row.classList.toggle("selected", cb.checked);
      };
      const cell = el("td");
      cell.append(cb);
      const name = el("td", "file-name");
      name.append(
        el(
          "span",
          "file-icon",
          f.is_dir ? "▰" : f.is_symlink || f.symlink ? "↗" : "▤",
        ),
        button(
          f.name,
          () =>
            f.is_dir ? this.go(joinPath(this.path, f.name)) : this.edit(f),
          "link-button",
        ),
      );
      const more = el("td");
      more.append(button("⋯", () => this.properties(f), "icon-button"));
      row.append(
        cell,
        name,
        el("td", "", f.is_dir ? "—" : bytes(f.size)),
        el("td", "file-mtime", when(f.mtime)),
        more,
      );
      body.append(row);
    }
    table.append(body);
    this.table.append(table);
    if (!visible.length)
      this.table.append(el("p", "empty-small", t("emptyDirectory")));
    this.selectedCount.textContent = this.selected.size
      ? String(this.selected.size)
      : "";
  }
  private async mkdir() {
    if (!this.host) return;
    const name = await promptValue(t("newFolder"));
    if (!name) return;
    await api.fs("manage", {
      host_id: this.host,
      path: joinPath(this.path, name),
      action: "mkdir",
    });
    await this.reload();
  }
  private async newFile() {
    if (!this.host) return;
    const name = await promptValue(t("newFile"));
    if (!name) return;
    await api.fs("write", {
      host_id: this.host,
      path: joinPath(this.path, name),
      text: "",
      create_only: true,
    });
    await this.reload();
  }
  private async downloadSelected() {
    for (const name of this.selected) {
      const entry = this.entries.find((e) => e.name === name);
      if (entry?.is_dir) {
        notify("Use tar/zip in the terminal to download a directory");
        continue;
      }
      await this.parent.download(this.host, joinPath(this.path, name));
    }
  }
  private async removeSelected() {
    if (!this.selected.size) return;
    if (
      !(await confirmAction({
        title: t("delete"),
        message: t("confirmDelete") + "\n" + [...this.selected].join("\n"),
        variant: "danger",
        confirmText: t("delete"),
      }))
    )
      return;
    for (const name of this.selected)
      await api.fs("manage", {
        action: "remove",
        host_id: this.host,
        path: joinPath(this.path, name),
      });
    await this.reload();
  }
  private async copySelected() {
    const target = this.parent.other(this.index);
    if (!target.host || !this.selected.size) return;
    for (const name of this.selected) {
      await api.fs("transfer", {
        action: "copy",
        source_host: this.host,
        source_path: joinPath(this.path, name),
        target_host: target.host,
        target_path: joinPath(target.path, name),
      });
    }
    notify(t("transferStarted"));
  }
  private async properties(f: FileEntry) {
    const d = dialog(t("properties"));
    const path = joinPath(this.path, f.name);
    const dl = el("dl", "properties");
    for (const [k, v] of [
      [t("name"), f.name],
      [t("path"), path],
      [t("size"), bytes(f.size)],
      [t("modified"), when(f.mtime)],
      [t("permissions"), String(f.mode)],
    ])
      dl.append(el("dt", "", k), el("dd", "", v));
    d.body.append(dl);
    d.footer.append(
      button(t("rename"), async () => {
        const name = await promptValue(t("rename"), f.name);
        if (name && name !== f.name) {
          await api.fs("manage", {
            action: "rename",
            host_id: this.host,
            path,
            target: joinPath(this.path, name),
          });
          d.close();
          await this.reload();
        }
      }),
      button(t("permissions"), async () => {
        const mode = await promptValue(t("permissions"), "0644");
        if (mode) {
          await api.fs("manage", {
            action: "chmod",
            host_id: this.host,
            path,
            mode,
          });
          d.close();
          await this.reload();
        }
      }),
      button(t("download"), () => this.parent.download(this.host, path)),
      button(t("close"), () => d.close()),
    );
  }
  private async edit(f: FileEntry) {
    if (!isEditorSizeAllowed(f.size)) {
      notify(t("fileLimit"));
      return;
    }
    const path = joinPath(this.path, f.name);
    const result = await api.fs("read", {
      host_id: this.host,
      path,
      offset: 0,
      limit: 2 * 1024 * 1024,
    });
    if (result.truncated) {
      notify(t("fileLimit"));
      return;
    }
    let raw: Uint8Array;
    if (result.data_base64)
      raw = Uint8Array.from(atob(result.data_base64), (c) => c.charCodeAt(0));
    else raw = new TextEncoder().encode(result.text || "");
    const decoded = decodeEditorContent(raw);
    if (!decoded.ok) {
      notify(t("fileLimit"));
      return;
    }
    let version = result.version;
    let editor: RemoteEditorHandle;
    editor = openRemoteEditor({
      filename: f.name,
      path,
      content: decoded.content,
      readOnly: decoded.content.encoding !== "utf-8",
      notice:
        decoded.content.encoding === "gb18030"
          ? "GB18030 · " + t("readOnly")
          : "",
      onSave: async () => {
        try {
          const encoded = encodeEditorContent(
            editor.getContent(),
            decoded.content,
          );
          const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(
            encoded,
          );
          const saved = await api.fs("write", {
            host_id: this.host,
            path,
            text,
            expected_version: version,
          });
          version = saved?.version || version;
          notify(t("saved"));
          return true;
        } catch (e) {
          showError(e);
          return false;
        }
      },
      onClose: () => {
        void this.reload().catch(showError);
      },
    });
  }
}
