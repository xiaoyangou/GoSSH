export class APIError extends Error {
  constructor(
    public code: string,
    message: string,
    public status: number,
    public detail: any = null,
  ) {
    super(message);
    this.name = "APIError";
  }
}
let csrf = "";
export function setCSRF(value: string) {
  csrf = value || "";
}
export function getCSRF() {
  return csrf;
}
export async function request<T = any>(
  path: string,
  data?: unknown,
  method?: string,
  signal?: AbortSignal,
): Promise<T> {
  const verb = method || (data === undefined ? "GET" : "POST");
  const headers: Record<string, string> = { Accept: "application/json" };
  if (data !== undefined) headers["Content-Type"] = "application/json";
  if (!["GET", "HEAD"].includes(verb) && csrf) headers["X-CSRF-Token"] = csrf;
  const response = await fetch(path, {
    method: verb,
    signal,
    credentials: "same-origin",
    cache: "no-store",
    headers,
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  let body: any = null;
  if (response.status !== 204) {
    const text = await response.text();
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        throw new APIError(
          "INVALID_RESPONSE",
          `HTTP ${response.status}`,
          response.status,
        );
      }
    }
  }
  if (!response.ok) {
    const e = body?.error;
    throw new APIError(
      e?.code || body?.code || "HTTP_ERROR",
      e?.message ||
        body?.error_description ||
        (typeof e === "string" ? e : `HTTP ${response.status}`),
      response.status,
      body,
    );
  }
  return body as T;
}

export const api = {
  status: () => request("/api/auth/status"),
  me: () => request("/api/auth/me"),
  login: (password: string) => request("/api/auth/login", { password }),
  setup: (password: string, setup_token: string) =>
    request("/api/auth/setup", { password, setup_token }),
  revokeOtherSessions: () => request("/api/auth/revoke-sessions", {}),
  logout: () => request("/api/auth/logout", {}),
  hosts: () => request("/api/hosts"),
  saveHost: (data: any, id?: string) =>
    request(
      id ? `/api/hosts/${encodeURIComponent(id)}` : "/api/hosts",
      data,
      id ? "PATCH" : "POST",
    ),
  deleteHost: (id: string) =>
    request(`/api/hosts/${encodeURIComponent(id)}`, {}, "DELETE"),
  revealHostCredential: (
    id: string,
    kind: "password" | "private_key",
    signal: AbortSignal,
  ) =>
    request<{ value: string }>(
      `/api/hosts/${encodeURIComponent(id)}/credential/reveal`,
      { kind },
      "POST",
      signal,
    ),
  probe: (id: string) =>
    request(`/api/hosts/${encodeURIComponent(id)}/probe`, {}),
  trust: (id: string, fingerprint: string) =>
    request(`/api/hosts/${encodeURIComponent(id)}/trust`, { fingerprint }),
  connect: (id: string) =>
    request(`/api/hosts/${encodeURIComponent(id)}/connect`, {}),
  importHosts: (text: string, format: string) =>
    request("/api/hosts/import", { text, format }),
  exportHosts: () => request("/api/hosts/export"),
  sessions: (offset = 0) => request(`/api/sessions?limit=100&offset=${offset}`),
  openSession: (host_id: string, tmux: boolean) =>
    request("/api/sessions", { host_id, cols: 100, rows: 30, tmux }),
  control: (id: string, action: string, extra: any = {}) =>
    request(`/api/sessions/${encodeURIComponent(id)}/control`, {
      action,
      ...extra,
    }),
  fs: (action: string, data: any) => request(`/api/fs/${action}`, data),
  jobs: async () => {
    const jobs = new Map<string, any>();
    let offset = 0;
    for (;;) {
      const result = await request("/api/jobs?limit=100&offset=" + offset);
      const entries = Array.isArray(result) ? result : result.jobs;
      for (const job of entries || []) {
        const id = job.job_id || job.id;
        if (id) jobs.set(id, job);
      }
      if (!result.truncated) return [...jobs.values()];
      const next = result.next_cursor;
      if (
        !Array.isArray(entries) ||
        !Number.isSafeInteger(next) ||
        next <= offset ||
        next !== offset + entries.length ||
        (Number.isSafeInteger(result.total) && next >= result.total)
      )
        throw new Error("Invalid jobs cursor");
      offset = next;
    }
  },
  jobStatus: (id: string) => request(`/api/jobs/${encodeURIComponent(id)}`),
  job: (id: string, cursor = 0, stream = "stdout") =>
    request(
      `/api/jobs/${encodeURIComponent(id)}?cursor=${cursor}&stream=${stream}&limit=32768`,
    ),
  jobControl: (id: string, action: string) =>
    request(`/api/jobs/${encodeURIComponent(id)}/${action}`, {}),
  exec: (data: any) => request("/api/exec", data),
  transfers: () => request("/api/transfers"),
  tunnels: () => request("/api/tunnels"),
  tunnel: (data: any) => request("/api/tunnels", data),
  mcpInfo: () => request("/api/mcp/info"),
  snippets: () => request("/api/snippets"),
  exportSnippets: () => request("/api/snippets/export"),
  importSnippets: (snippets: any[]) =>
    request("/api/snippets/import", { snippets }),
  saveSnippet: (data: any, id?: string) =>
    request(
      id ? `/api/snippets/${encodeURIComponent(id)}` : "/api/snippets",
      data,
      id ? "PATCH" : "POST",
    ),
  deleteSnippet: (id: string) =>
    request(`/api/snippets/${encodeURIComponent(id)}`, {}, "DELETE"),
  clients: () => request("/api/oauth/clients"),
  saveClient: (data: any, id?: string) =>
    request(
      id
        ? `/api/oauth/clients/${encodeURIComponent(id)}`
        : "/api/oauth/clients",
      data,
      id ? "PATCH" : "POST",
    ),
  revokeClient: (id: string) =>
    request(`/api/oauth/clients/${encodeURIComponent(id)}`, {}, "DELETE"),
  audit: () => request("/api/audit?limit=200"),
  metrics: () => request("/api/metrics"),
  authChallenges: () => request("/api/auth-challenges"),
  answerChallenge: (id: string, answers: string[]) =>
    request(`/api/auth-challenges/${encodeURIComponent(id)}`, { answers }),
};
export function websocketURL(id: string, cursor: number) {
  const url = new URL(
    `/api/sessions/${encodeURIComponent(id)}/ws`,
    location.href,
  );
  url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
  url.searchParams.set("cursor", String(cursor));
  return url.href;
}
