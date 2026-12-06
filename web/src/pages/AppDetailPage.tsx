import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson } from "../api";
import { ActionMenu, type ActionMenuLine } from "../components/dropdown";
import { Icon, type IconName } from "../components/Icon";
import { DeleteAppDialog } from "../components/DeleteAppDialog";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { TabDomains } from "../components/app/TabDomains";
import { TabEnv } from "../components/app/TabEnv";
import { TabGeneral } from "../components/app/TabGeneral";
import { TabLogsDeploys } from "../components/app/TabLogsDeploys";
import { TabOverview } from "../components/app/TabOverview";
import { TabTasks } from "../components/app/TabTasks";
import { TabTerminal } from "../components/app/TabTerminal";
import { TabVolumesFiles } from "../components/app/TabVolumesFiles";
import { useI18n } from "../i18n";
import { type AppTab, type SettingsSection, abaDaUrl } from "../lib/appTabs";
import { canUseTerminal, hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, UserInfo } from "../types";

export function AppDetailPage({
  appId,
  user,
  onNavigate,
}: {
  appId: number;
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const canUpdate = hasPerm(user, "apps", "update");
  const canDelete = hasPerm(user, "apps", "delete");
  const canTerminal = canUseTerminal(user);
  const canManageShared = hasPerm(user, "secrets", "create");
  const canFetchSecrets = hasPerm(user, "secrets", "read");
  const canFetchInfra = hasPerm(user, "integrations", "read");
  const canUploadTls = hasPerm(user, "tls", "update");
  const readOnly = isReadOnlyRole(user);

  const [app, setApp] = useState<AppView | null>(null);
  const [loading, setLoading] = useState(true);
  const [nav, setNav] = useState(() => abaDaUrl(window.location.search, canTerminal));
  const { tab, section } = nav;
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Troca de aba/seção vai para a URL sem recarregar; assim, recarregar a página mantém a aba.
  const irPara = (novaTab: AppTab, novaSecao: SettingsSection = section) => {
    setNav({ tab: novaTab, section: novaSecao });
    const params = new URLSearchParams(window.location.search);
    params.set("tab", novaTab);
    if (novaTab === "settings") params.set("section", novaSecao);
    else params.delete("section");
    const qs = params.toString();
    window.history.replaceState(window.history.state, "", `${window.location.pathname}?${qs}`);
  };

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

  // Referência estável: o TabLogsDeploys reabre o stream de logs quando ela muda.
  const reloadApp = useCallback(() => void load(), [load]);

  const handleDeploy = async () => {
    if (!app) return;
    try {
      const res = await apiJson<{ deployment_id: number }>("POST", `/api/apps/${app.id}/deploy`);
      pushToast("success", t("apps.deployQueued", { id: res.deployment_id }));
      irPara("deployments");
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
    setDeleting(true);
    try {
      await apiJson("DELETE", `/api/apps/${app.id}`);
      pushToast("success", t("common.deleted"));
      setDeleteOpen(false);
      onNavigate("/apps");
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setDeleting(false);
    }
  };

  if (loading && !app) {
    return <div class="muted">{t("common.loading")}</div>;
  }

  if (!app) {
    return (
      <div class="stack screen-in">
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
    { id: "overview", labelKey: "apps.tabOverview", icon: "dashboard" },
    { id: "deployments", labelKey: "apps.tabDeployments", icon: "logs" },
    ...(canTerminal ? [{ id: "terminal" as AppTab, labelKey: "apps.tabTerminal", icon: "terminal" as IconName }] : []),
    { id: "settings", labelKey: "apps.tabSettings", icon: "settings" },
  ];

  const secoes: Array<{ id: SettingsSection; labelKey: string; icon: IconName }> = [
    { id: "general", labelKey: "apps.tabGeneral", icon: "settings" },
    { id: "env", labelKey: "apps.tabEnv", icon: "lock" },
    { id: "domains", labelKey: "apps.tabDomains", icon: "globe" },
    { id: "storage", labelKey: "apps.tabStorage", icon: "folder" },
    { id: "tasks", labelKey: "apps.tabTasks", icon: "clock" },
  ];

  const menuLines: ActionMenuLine[] = [];

  if (app.container && canUpdate) {
    menuLines.push(
      {
        id: "toggle",
        label: app.upstream ? t("apps.stop") : t("apps.start"),
        icon: <Icon name={app.upstream ? "stop" : "play"} size={14} />,
        onSelect: () => void handleLifecycle(app.upstream ? "stop" : "start"),
      },
      {
        id: "restart",
        label: t("apps.restart"),
        icon: <Icon name="refresh" size={14} />,
        onSelect: () => void handleLifecycle("restart"),
      },
    );
  }

  if (app.primary_domain) {
    menuLines.push({
      id: "open-url",
      label: app.primary_domain,
      hint: `https://${app.primary_domain}`,
      icon: <Icon name="external" size={14} />,
      onSelect: () => window.open(`https://${app.primary_domain}`, "_blank", "noopener,noreferrer"),
    });
  }

  if (canDelete) {
    if (menuLines.length > 0) {
      menuLines.push({ kind: "separator", id: "sep-danger" });
    }
    menuLines.push({
      id: "delete",
      label: t("common.delete"),
      icon: <Icon name="trash" size={14} />,
      tone: "danger",
      opensModal: true,
      onSelect: () => setDeleteOpen(true),
    });
  }

  return (
    <div class="stack screen-in">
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
            <h1 class="page-title heading">{app.name}</h1>
            <StatusBadge tone={tone} label={statusLabel} />
          </div>
          <div class="row muted mono" style={{ fontSize: "12.5px" }}>
            <span>{app.source}</span>
            {app.primary_domain && (
              <a href={`https://${app.primary_domain}`} target="_blank" rel="noopener noreferrer">
                https://{app.primary_domain}
              </a>
            )}
          </div>
        </div>

        <div class="header-actions">
          {readOnly && (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          )}
          {app.primary_domain && (
            <a
              class="btn btn-sm"
              href={`https://${app.primary_domain}`}
              target="_blank"
              rel="noopener noreferrer"
            >
              <Icon name="external" size={14} />
              <span>{t("apps.visit")}</span>
            </a>
          )}
          {canUpdate && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => void handleDeploy()}>
              <Icon name="rocket" size={14} />
              <span>{t("apps.deployNow")}</span>
            </button>
          )}
          {app.container && canUpdate && (
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => void handleLifecycle(app.upstream ? "stop" : "start")}
            >
              <Icon name={app.upstream ? "stop" : "play"} size={14} />
              <span>{app.upstream ? t("apps.stop") : t("apps.start")}</span>
            </button>
          )}
          {menuLines.length > 0 && (
            <ActionMenu
              ariaLabel={`${t("common.actions")} · ${app.name}`}
              align="end"
              width={240}
              triggerClassName="btn btn-icon btn-sm"
              lines={menuLines}
            >
              {() => <Icon name="moreVertical" size={15} />}
            </ActionMenu>
          )}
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
            onClick={() => irPara(item.id)}
          >
            <Icon name={item.icon} size={14} />
            <span>{t(item.labelKey)}</span>
          </button>
        ))}
      </div>

      <div key={tab} class="tab-panel">
        {tab === "overview" && (
          <TabOverview
            app={app}
            canUpdate={canUpdate}
            onTab={irPara}
            onDeploy={() => void handleDeploy()}
          />
        )}
        {tab === "deployments" && (
          <TabLogsDeploys app={app} onReloadApp={reloadApp} canEdit={canUpdate} />
        )}
        {tab === "terminal" && canTerminal && <TabTerminal app={app} />}
        {tab === "settings" && (
          <div class="settings-layout">
            <nav class="settings-nav" aria-label={t("overview.settingsNav")}>
              {secoes.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-current={section === item.id ? "page" : undefined}
                  onClick={() => irPara("settings", item.id)}
                >
                  <Icon name={item.icon} size={14} />
                  <span>{t(item.labelKey)}</span>
                </button>
              ))}
            </nav>
            <div class="settings-body">
              {section === "general" && (
                <TabGeneral
                  app={app}
                  onUpdated={setApp}
                  canEdit={canUpdate}
                  canFetchInfra={canFetchInfra}
                />
              )}
              {section === "env" && (
                <TabEnv
                  app={app}
                  onUpdated={setApp}
                  canEdit={canUpdate}
                  canManageShared={canManageShared}
                  canFetchSecrets={canFetchSecrets}
                />
              )}
              {section === "domains" && (
                <TabDomains appId={app.id} canEdit={canUpdate} canUploadTls={canUploadTls} />
              )}
              {section === "storage" && <TabVolumesFiles appId={app.id} canEdit={canUpdate} canPurge={canDelete} />}
              {section === "tasks" && <TabTasks appId={app.id} canEdit={canUpdate} />}
            </div>
          </div>
        )}
      </div>

      <DeleteAppDialog
        open={deleteOpen}
        name={app.name}
        deleting={deleting}
        onCancel={() => setDeleteOpen(false)}
        onConfirm={() => void handleDelete()}
      />
    </div>
  );
}
