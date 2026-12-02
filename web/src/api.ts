const TOKEN_KEY = "cais_token";

export class ApiHttpError extends Error {
  status: number;
  payload: Record<string, unknown> | null;

  constructor(status: number, message: string, payload: Record<string, unknown> | null = null) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string, persist = true): void {
  try {
    localStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(TOKEN_KEY);
    if (persist) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      sessionStorage.setItem(TOKEN_KEY, token);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

export function clearStoredToken(): void {
  try {
    localStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // ignore
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function onUnauthorized(handler: () => void): void {
  unauthorizedHandler = handler;
}

export async function apiFetch<T = unknown>(
  path: string,
  options: RequestInit & { skipAuthRedirect?: boolean } = {},
): Promise<T> {
  const { skipAuthRedirect, headers: customHeaders, body, ...rest } = options;
  const headers = new Headers(customHeaders);
  const token = getStoredToken();
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (body && typeof body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, { ...rest, headers, body });
  const contentType = res.headers.get("content-type") || "";
  let parsed: unknown = null;

  if (res.status !== 204) {
    const raw = await res.text();
    if (raw) {
      if (contentType.includes("application/json")) {
        try {
          parsed = JSON.parse(raw);
        } catch {
          parsed = { raw };
        }
      } else {
        try {
          parsed = JSON.parse(raw);
        } catch {
          parsed = { message: raw };
        }
      }
    }
  }

  if (!res.ok) {
    const obj = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    const msg =
      (obj && typeof obj.error === "string" && obj.error) ||
      (obj && typeof obj.message === "string" && obj.message) ||
      `HTTP ${res.status}`;
    if (res.status === 401 && !skipAuthRedirect && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiHttpError(res.status, msg, obj);
  }

  return parsed as T;
}

export function apiJson<T = unknown>(
  method: string,
  path: string,
  body?: unknown,
  opts?: { skipAuthRedirect?: boolean },
): Promise<T> {
  return apiFetch<T>(path, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
    ...opts,
  });
}

export function extractArray<T>(data: unknown, keys: string[] = []): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === "object") {
    const record = data as Record<string, unknown>;
    for (const k of keys) {
      if (Array.isArray(record[k])) return record[k] as T[];
    }
  }
  return [];
}

export interface SseCallbacks {
  onLine: (line: string) => void;
  onEnd?: (status: string) => void;
  onOpen?: () => void;
  onError?: (err: string) => void;
}

/** Consome SSE via fetch com Authorization header (EventSource nativo não envia Bearer). */
export function streamSse(path: string, cb: SseCallbacks): () => void {
  const controller = new AbortController();

  (async () => {
    try {
      const headers: Record<string, string> = { Accept: "text/event-stream" };
      const token = getStoredToken();
      if (token) headers.Authorization = `Bearer ${token}`;

      const res = await fetch(path, {
        headers,
        signal: controller.signal,
        cache: "no-store",
      });
      if (!res.ok || !res.body) {
        let msg = `HTTP ${res.status}`;
        try {
          const text = await res.text();
          const j = JSON.parse(text);
          if (j?.error) msg = j.error;
        } catch {
          // keep status message
        }
        cb.onError?.(msg);
        return;
      }
      cb.onOpen?.();

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let currentEvent = "message";
      let dataLines: string[] = [];

      const flushEvent = () => {
        if (dataLines.length === 0) {
          currentEvent = "message";
          return;
        }
        const payload = dataLines.join("\n");
        if (currentEvent === "end") {
          cb.onEnd?.(payload);
        } else {
          cb.onLine(payload);
        }
        currentEvent = "message";
        dataLines = [];
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx: number;
        while ((idx = buffer.indexOf("\n")) !== -1) {
          const rawLine = buffer.slice(0, idx).replace(/\r$/, "");
          buffer = buffer.slice(idx + 1);
          if (rawLine === "") {
            flushEvent();
          } else if (rawLine.startsWith(":")) {
            // heartbeat comment (: keep-alive)
          } else if (rawLine.startsWith("event:")) {
            currentEvent = rawLine.slice(6).trim();
          } else if (rawLine.startsWith("data:")) {
            dataLines.push(rawLine.slice(5).trimStart());
          }
        }
      }
      flushEvent();
    } catch (err) {
      if ((err as Error)?.name === "AbortError") return;
      cb.onError?.((err as Error)?.message || "stream error");
    }
  })();

  return () => controller.abort();
}

export function buildTerminalWsUrl(appId: number): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const token = getStoredToken();
  const q = token ? `?token=${encodeURIComponent(token)}` : "";
  return `${proto}//${window.location.host}/api/apps/${appId}/terminal${q}`;
}

/** Busca manifest HTML/JSON autenticado via Bearer e abre o fluxo em nova aba sem precisar de cookie. */
export async function openAuthenticatedFlow(path: string): Promise<void> {
  const headers = new Headers();
  const token = getStoredToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch(path, { headers });
  const ctype = res.headers.get("content-type") || "";
  const raw = await res.text();
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(raw);
      if (parsed?.error) msg = parsed.error;
    } catch {
      if (raw) msg = raw;
    }
    throw new ApiHttpError(res.status, msg);
  }

  if (ctype.includes("application/json")) {
    const data = JSON.parse(raw) as {
      url?: string;
      action_url?: string;
      html?: string;
      manifest?: unknown;
    };
    if (data.html) {
      const win = window.open("", "_blank");
      if (win) {
        win.document.open();
        win.document.write(data.html);
        win.document.close();
      }
      return;
    }
    if (data.action_url && data.manifest) {
      const form = document.createElement("form");
      form.method = "POST";
      form.action = data.action_url;
      form.target = "_blank";
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = "manifest";
      input.value = typeof data.manifest === "string" ? data.manifest : JSON.stringify(data.manifest);
      form.appendChild(input);
      document.body.appendChild(form);
      form.submit();
      form.remove();
      return;
    }
    if (data.url) {
      window.open(data.url, "_blank", "noopener,noreferrer");
    }
    return;
  }

  const win = window.open("", "_blank");
  if (win) {
    win.document.open();
    win.document.write(raw);
    win.document.close();
  }
}
