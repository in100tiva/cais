import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray, streamSse } from "../../api";
import { SelectMenu, type SelectOption } from "../dropdown";
import { Icon } from "../Icon";
import { StatusBadge } from "../StatusBadge";
import { pushToast } from "../Toast";
import { useI18n } from "../../i18n";
import type { AppView, Deployment } from "../../types";

export function TabLogsDeploys({
  app,
  onReloadApp,
  canEdit = true,
}: {
  app: AppView;
  onReloadApp: () => void;
  canEdit?: boolean;
}): JSX.Element {
  const { t } = useI18n();
  const [deploys, setDeploys] = useState<Deployment[]>([]);
  const [mode, setMode] = useState<"runtime" | "deploy">(
    app.latest_deployment_id ? "deploy" : "runtime",
  );
  const [selectedDepId, setSelectedDepId] = useState<number | null>(
    app.latest_deployment_id ?? null,
  );
  const [lines, setLines] = useState<string[]>([]);
  const [streamState, setStreamState] = useState<"connecting" | "connected" | "ended" | "error">("connecting");
  const [endStatus, setEndStatus] = useState("");
  const [filterText, setFilterText] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [streamNonce, setStreamNonce] = useState(0);
  const boxRef = useRef<HTMLDivElement>(null);

  const loadDeploys = useCallback(async () => {
    try {
      const res = await apiFetch<unknown>(`/api/apps/${app.id}/deployments`);
      const list = extractArray<Deployment>(res, ["deployments"]);
      setDeploys(list);
      if (list.length > 0 && selectedDepId == null) {
        setSelectedDepId(list[0].id);
      }
    } catch {
      // ignore
    }
  }, [app.id, selectedDepId]);

  useEffect(() => {
    void loadDeploys();
  }, [loadDeploys]);

  useEffect(() => {
    setLines([]);
    setEndStatus("");
    if (mode === "deploy" && !selectedDepId) {
      setStreamState("ended");
      return;
    }
    setStreamState("connecting");
    const url =
      mode === "runtime"
        ? `/api/apps/${app.id}/logs`
        : `/api/deployments/${selectedDepId}/logs`;

    const stop = streamSse(url, {
      onOpen: () => setStreamState("connected"),
      onLine: (line) => {
        setLines((prev) => (prev.length > 2500 ? [...prev.slice(-2000), line] : [...prev, line]));
      },
      onEnd: (status) => {
        setStreamState("ended");
        setEndStatus(status);
        void loadDeploys();
        onReloadApp();
      },
      onError: () => {
        setStreamState("error");
      },
    });

    return stop;
  }, [app.id, mode, selectedDepId, streamNonce, loadDeploys, onReloadApp]);

  useEffect(() => {
    if (autoScroll && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [lines, autoScroll]);

  const visibleLines = filterText.trim()
    ? lines.filter((l) => l.toLowerCase().includes(filterText.toLowerCase()))
    : lines;

  const handleDownload = () => {
    const blob = new Blob([lines.join("\n")], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${app.name}-${mode === "runtime" ? "runtime" : `deploy-${selectedDepId}`}.log`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const handleCancel = async (depId: number) => {
    try {
      await apiJson("POST", `/api/deployments/${depId}/cancel`);
      pushToast("info", t("appLogs.cancelDeploy"));
      void loadDeploys();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleRollback = async (depId: number) => {
    if (!window.confirm(t("appLogs.rollbackConfirm", { id: depId }))) return;
    try {
      await apiJson("POST", `/api/apps/${app.id}/rollback/${depId}`);
      pushToast("success", t("appLogs.rollbackQueued", { id: depId }));
      void loadDeploys();
      onReloadApp();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const badgeTone =
    streamState === "connected"
      ? "ok"
      : streamState === "connecting"
        ? "accent"
        : streamState === "error"
          ? "err"
          : "neutral";

  const badgeLabel =
    streamState === "connected"
      ? t("appLogs.connected")
      : streamState === "connecting"
        ? t("appLogs.connecting")
        : streamState === "error"
          ? t("appLogs.error")
          : t("appLogs.ended", { status: endStatus || "-" });

  const deployOptions: SelectOption[] = deploys.map((d) => ({
    value: String(d.id),
    label: `#${d.id} (${d.status})`,
    hint: d.commit_sha ? d.commit_sha.slice(0, 8) : undefined,
  }));

  return (
    <div class="stack tab-panel">
      <div class="card stack">
        <div class="row-between">
          <div class="row">
            <button
              type="button"
              class={`btn btn-sm${mode === "deploy" ? " btn-primary" : ""}`}
              onClick={() => setMode("deploy")}
            >
              {t("appLogs.deployLogs")}
            </button>
            <button
              type="button"
              class={`btn btn-sm${mode === "runtime" ? " btn-primary" : ""}`}
              onClick={() => setMode("runtime")}
            >
              {t("appLogs.runtimeLogs")}
            </button>
            <StatusBadge tone={badgeTone} label={badgeLabel} />
          </div>

          <div class="row" style={{ gap: "6px" }}>
            {mode === "deploy" && deploys.length > 0 && (
              <div style={{ minWidth: "165px" }}>
                <SelectMenu
                  size="sm"
                  align="end"
                  ariaLabel={t("appLogs.selectDeploy")}
                  value={selectedDepId != null ? String(selectedDepId) : null}
                  options={deployOptions}
                  searchable={deployOptions.length >= 8}
                  onChange={(v) => setSelectedDepId(Number(v))}
                />
              </div>
            )}
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => setAutoScroll((v) => !v)}
            >
              {autoScroll ? t("appLogs.autoScrollOn") : t("appLogs.autoScrollOff")}
            </button>
            <button type="button" class="btn btn-sm" onClick={() => setStreamNonce((n) => n + 1)}>
              <Icon name="refresh" size={13} />
              <span>{t("common.reconnect")}</span>
            </button>
            <button type="button" class="btn btn-sm" onClick={() => setLines([])}>
              {t("common.clear")}
            </button>
            <button type="button" class="btn btn-sm" onClick={handleDownload} disabled={lines.length === 0}>
              <Icon name="backup" size={13} />
              <span>{t("common.download")}</span>
            </button>
          </div>
        </div>

        <input
          class="input"
          type="search"
          placeholder={t("appLogs.filterPlaceholder")}
          value={filterText}
          onInput={(e) => setFilterText((e.target as HTMLInputElement).value)}
        />

        <div class="terminal-surface" ref={boxRef}>
          {visibleLines.length === 0 ? (
            <span class="muted">{t("appLogs.waiting")}</span>
          ) : (
            visibleLines.join("\n")
          )}
        </div>
      </div>

      <div class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">DEPLOYMENTS · SSE</div>
            <h3 class="card-title" style={{ margin: 0 }}>
              {t("appLogs.historyTitle")}
            </h3>
          </div>
          <button type="button" class="btn btn-sm" onClick={() => void loadDeploys()}>
            <Icon name="refresh" size={13} />
            <span>{t("common.refresh")}</span>
          </button>
        </div>

        {deploys.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appLogs.noDeploys")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>{t("common.status")}</th>
                  <th>{t("appLogs.stage")}</th>
                  <th>{t("appLogs.commit")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {deploys.map((dep) => {
                  const tone =
                    dep.status === "succeeded"
                      ? "ok"
                      : dep.status === "running" || dep.status === "queued"
                        ? "accent"
                        : dep.status === "failed"
                          ? "err"
                          : "neutral";
                  return (
                    <tr key={dep.id}>
                      <td class="mono tabular-nums" style={{ fontWeight: 650 }}>
                        #{dep.id}
                      </td>
                      <td>
                        <StatusBadge tone={tone} label={dep.status} />
                        {dep.error && (
                          <div class="muted" style={{ fontSize: "11.5px", marginTop: "3px" }}>
                            {dep.error}
                          </div>
                        )}
                      </td>
                      <td class="mono">{dep.stage || "-"}</td>
                      <td class="mono tabular-nums">{dep.commit_sha ? dep.commit_sha.slice(0, 8) : "-"}</td>
                      <td>
                        <div class="row" style={{ gap: "6px" }}>
                          <button
                            type="button"
                            class="btn btn-sm"
                            onClick={() => {
                              setSelectedDepId(dep.id);
                              setMode("deploy");
                            }}
                          >
                            <Icon name="logs" size={13} />
                            <span>{t("appLogs.viewLogs")}</span>
                          </button>
                          {canEdit && (dep.status === "queued" || dep.status === "running") && (
                            <button
                              type="button"
                              class="btn btn-danger btn-sm"
                              onClick={() => void handleCancel(dep.id)}
                            >
                              {t("appLogs.cancelDeploy")}
                            </button>
                          )}
                          {canEdit && dep.status === "succeeded" && dep.kind === "deploy" && (
                            <button
                              type="button"
                              class="btn btn-sm"
                              onClick={() => void handleRollback(dep.id)}
                            >
                              {t("appLogs.rollback")}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
