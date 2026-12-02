import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson } from "../api";
import { Icon, type IconName } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { TabDomains } from "../components/app/TabDomains";
import { TabEnv } from "../components/app/TabEnv";
import { TabGeneral } from "../components/app/TabGeneral";
import { TabLogsDeploys } from "../components/app/TabLogsDeploys";
import { TabTasks } from "../components/app/TabTasks";
import { TabTerminal } from "../components/app/TabTerminal";
import { TabVolumesFiles } from "../components/app/TabVolumesFiles";
import { useI18n } from "../i18n";
import type { AppView } from "../types";

type AppTab = "general" | "env" | "domains" | "storage" | "logs" | "terminal" | "tasks";

function initialAppTab(): AppTab {
  const q = new URLSearchParams(window.location.search).get("tab");
  if (
    q === "general" ||
    q === "env" ||
    q === "domains" ||
    q === "storage" ||
    q === "logs" ||
    q === "terminal" ||
    q === "tasks"
  ) {
    return q;
  }
  return "general";
}

export function AppDetailPage({
  appId,
  onNavigate,
}: {
  appId: number;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const [app, setApp] = useState<AppView | null>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<AppTab>(initialAppTab);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiFetch<AppView>(`/api/apps/${appId}`);
      setApp(data);
    } catch {
      setApp(null);
    } finally {
      setLoading(false);
    }
  }, [appId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDeploy = async () => {
    if (!app) return;
    try {
      const res = await apiJson<{ deployment_id: number }>("POST", `/api/apps/${app.id}/deploy`);
      pushToast("success", t("apps.deployQueued", { id: res.deployment_id }));
      setTab("logs");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleLifecycle = async (action: "start" | "stop" | "restart") => {
    if (!app) return;
    try {
      const updated = await apiJson<AppView>("POST", `/api/apps/${app.id}/${action}`);
      setApp(updated);
      const msg =
        action === "start"
          ? t("apps.containerStarted")
          : action === "stop"
            ? t("apps.containerStopped")
            : t("apps.containerRestarted");
      pushToast("success", msg);
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDelete = async () => {
    if (!app) return;
    if (!window.confirm(t("apps.deleteConfirm", { name: app.name }))) return;
    try {
      await apiJson("DELETE", `/api/apps/${app.id}`);
      pushToast("success", t("common.deleted"));
      onNavigate("/apps");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  if (loading && !app) {
    return <div class="muted">{t("common.loading")}</div>;
  }

  if (!app) {
    return (
      <div class="stack">
        <div class="notice notice-err">{t("apps.notFound")}</div>
        <div>
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/apps")}>
            <Icon name="back" size={14} />
            <span>{t("common.back")}</span>
          </button>
        </div>
      </div>
    );
  }

  const tone = app.upstream ? "ok" : app.container ? "warn" : "neutral";
  const statusLabel = app.upstream
    ? t("apps.statusRunning")
    : app.container
      ? t("apps.statusStopped")
      : t("apps.statusPending");

  const tabs: Array<{ id: AppTab; labelKey: string; icon: IconName }> = [
    { id: "general", labelKey: "apps.tabGeneral", icon: "settings" },
    { id: "env", labelKey: "apps.tabEnv", icon: "lock" },
    { id: "domains", labelKey: "apps.tabDomains", icon: "globe" },
    { id: "storage", labelKey: "apps.tabStorage", icon: "folder" },
    { id: "logs", labelKey: "apps.tabLogs", icon: "logs" },
    { id: "terminal", labelKey: "apps.tabTerminal", icon: "terminal" },
    { id: "tasks", labelKey: "apps.tabTasks", icon: "clock" },
  ];

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <div class="row" style={{ gap: "10px", marginBottom: "6px" }}>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={() => onNavigate("/apps")}
              aria-label={t("common.back")}
            >
              <Icon name="back" size={15} />
            </button>
            <h1 class="page-title">{app.name}</h1>
            <StatusBadge tone={tone} label={statusLabel} />
          </div>
          <div class="row muted mono" style={{ fontSize: "12.5px" }}>
            <span>{app.source}</span>
            {app.domain && (
              <a href={`https://${app.domain}`} target="_blank" rel="noopener noreferrer">
                https://{app.domain}
              </a>
            )}
          </div>
        </div>

        <div class="header-actions">
          <button type="button" class="btn btn-primary btn-sm" onClick={() => void handleDeploy()}>
            <Icon name="rocket" size={14} />
            <span>{t("apps.deployNow")}</span>
          </button>
          {app.container && (
            <>
              <button
                type="button"
                class="btn btn-sm"
                onClick={() => void handleLifecycle(app.upstream ? "stop" : "start")}
              >
                <Icon name={app.upstream ? "stop" : "play"} size={14} />
                <span>{app.upstream ? t("apps.stop") : t("apps.start")}</span>
              </button>
              <button type="button" class="btn btn-sm" onClick={() => void handleLifecycle("restart")}>
                <Icon name="refresh" size={14} />
                <span>{t("apps.restart")}</span>
              </button>
            </>
          )}
          <button type="button" class="btn btn-danger btn-sm" onClick={() => void handleDelete()}>
            <Icon name="trash" size={14} />
            <span>{t("common.delete")}</span>
          </button>
        </div>
      </div>

      <div class="tabs" role="tablist">
        {tabs.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            class={`tab-btn${tab === item.id ? " active" : ""}`}
            onClick={() => setTab(item.id)}
          >
            <Icon name={item.icon} size={14} />
            <span>{t(item.labelKey)}</span>
          </button>
        ))}
      </div>

      {tab === "general" && <TabGeneral app={app} onUpdated={setApp} />}
      {tab === "env" && <TabEnv app={app} onUpdated={setApp} />}
      {tab === "domains" && <TabDomains appId={app.id} />}
      {tab === "storage" && <TabVolumesFiles appId={app.id} />}
      {tab === "logs" && <TabLogsDeploys app={app} onReloadApp={() => void load()} />}
      {tab === "terminal" && <TabTerminal app={app} />}
      {tab === "tasks" && <TabTasks appId={app.id} />}
    </div>
  );
}
