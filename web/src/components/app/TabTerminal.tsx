import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import { buildTerminalWsUrl } from "../../api";
import { Icon } from "../Icon";
import { StatusBadge } from "../StatusBadge";
import { useI18n } from "../../i18n";
import type { AppView } from "../../types";

function stripAnsi(text: string): string {
  // Remove common ANSI CSI / OSC escape sequences for clean display
  return text
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07]*(\x07|\x1b\\)/g, "");
}

export function TabTerminal({ app }: { app: AppView }): JSX.Element {
  const { t } = useI18n();
  const [status, setStatus] = useState<"disconnected" | "connecting" | "connected">("disconnected");
  const [output, setOutput] = useState<string>("");
  const [cmd, setCmd] = useState<string>("");
  const [history, setHistory] = useState<string[]>([]);
  const [histIdx, setHistIdx] = useState<number>(-1);
  const wsRef = useRef<WebSocket | null>(null);
  const screenRef = useRef<HTMLDivElement>(null);

  const appendText = useCallback((chunk: string) => {
    const clean = stripAnsi(chunk);
    setOutput((prev) => {
      const next = prev + clean;
      return next.length > 80000 ? next.slice(-60000) : next;
    });
  }, []);

  const connect = useCallback(() => {
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    setStatus("connecting");
    const ws = new WebSocket(buildTerminalWsUrl(app.id));
    wsRef.current = ws;

    ws.onopen = () => {
      setStatus("connected");
      appendText(`${t("appTerminal.banner", { name: app.name })}\n`);
    };

    ws.onmessage = async (ev) => {
      if (typeof ev.data === "string") {
        appendText(ev.data);
      } else if (ev.data instanceof Blob) {
        appendText(await ev.data.text());
      }
    };

    ws.onerror = () => {
      appendText(`\n[${t("appTerminal.connError")}]\n`);
    };

    ws.onclose = () => {
      setStatus("disconnected");
      appendText(`\n[${t("appTerminal.closed")}]\n`);
    };
  }, [app.id, app.name, appendText, t]);

  const disconnect = useCallback(() => {
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    setStatus("disconnected");
  }, []);

  useEffect(() => {
    if (app.container && app.upstream) {
      connect();
    }
    return () => {
      if (wsRef.current) wsRef.current.close();
    };
  }, [app.container, app.upstream, connect]);

  useEffect(() => {
    if (screenRef.current) {
      screenRef.current.scrollTop = screenRef.current.scrollHeight;
    }
  }, [output]);

  const sendRaw = (payload: string) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(payload);
    }
  };

  const handleSend = (e: Event) => {
    e.preventDefault();
    if (!cmd) {
      sendRaw("\n");
      return;
    }
    sendRaw(`${cmd}\n`);
    setHistory((prev) => [cmd, ...prev.slice(0, 49)]);
    setHistIdx(-1);
    setCmd("");
  };

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "ArrowUp") {
      e.preventDefault();
      const next = Math.min(histIdx + 1, history.length - 1);
      if (history[next] !== undefined) {
        setHistIdx(next);
        setCmd(history[next]);
      }
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = histIdx - 1;
      if (next < 0) {
        setHistIdx(-1);
        setCmd("");
      } else {
        setHistIdx(next);
        setCmd(history[next]);
      }
    }
  };

  const tone = status === "connected" ? "ok" : status === "connecting" ? "accent" : "neutral";
  const label =
    status === "connected"
      ? t("appTerminal.connected")
      : status === "connecting"
        ? t("appTerminal.connecting")
        : t("appTerminal.disconnected");

  return (
    <div class="card stack tab-panel">
      <div class="row-between">
        <div>
          <div class="kicker">WEBSOCKET · SHELL</div>
          <h3 class="card-title" style={{ marginBottom: "2px" }}>
            {t("appTerminal.title")}
          </h3>
          <p class="muted" style={{ margin: 0, fontSize: "12.5px" }}>
            {t("appTerminal.subtitle")}
          </p>
        </div>
        <div class="row" style={{ gap: "6px" }}>
          <StatusBadge tone={tone} label={label} />
          {status === "connected" ? (
            <button type="button" class="btn btn-sm" onClick={disconnect}>
              {t("common.disconnect")}
            </button>
          ) : (
            <button type="button" class="btn btn-primary btn-sm" onClick={connect}>
              {t("common.connect")}
            </button>
          )}
          <button type="button" class="btn btn-sm" onClick={() => setOutput("")}>
            {t("common.clear")}
          </button>
        </div>
      </div>

      {(!app.container || !app.upstream) && (
        <div class="notice notice-warn">{t("appTerminal.notRunning")}</div>
      )}

      <div class="terminal-surface" ref={screenRef} aria-live="polite">
        {output}
      </div>

      <form class="terminal-input-row" onSubmit={handleSend}>
        <input
          class="input mono"
          disabled={status !== "connected"}
          placeholder={t("appTerminal.placeholder")}
          value={cmd}
          onInput={(e) => setCmd((e.target as HTMLInputElement).value)}
          onKeyDown={handleKeyDown}
        />
        <button type="submit" class="btn btn-primary btn-sm" disabled={status !== "connected"}>
          <Icon name="terminal" size={14} />
          <span>{t("appTerminal.send")}</span>
        </button>
        <button
          type="button"
          class="btn btn-sm mono"
          disabled={status !== "connected"}
          onClick={() => sendRaw("\x03")}
        >
          Ctrl+C
        </button>
        <button
          type="button"
          class="btn btn-sm mono"
          disabled={status !== "connected"}
          onClick={() => sendRaw("\x04")}
        >
          Ctrl+D
        </button>
      </form>
    </div>
  );
}
