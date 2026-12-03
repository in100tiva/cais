import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { ActionMenu, type ActionMenuLine } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, HostMetrics, ManagedDatabase, UptimeCheck, UserInfo } from "../types";

interface DashboardPageProps {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}

export function DashboardPage({ user, onNavigate }: DashboardPageProps): JSX.Element {
  const { t } = useI18n();
  const canCreateApp = hasPerm(user, "apps", "create");
  const canUpdateApp = hasPerm(user, "apps", "update");
  const canCreateDb = hasPerm(user, "databases", "create");
  const canDeployTpl = hasPerm(user, "templates", "create") || hasPerm(user, "templates", "update");
  const readOnly = isReadOnlyRole(user);
  const [metrics, setMetrics] = useState<HostMetrics | null>(null);
  const [apps, setApps] = useState<AppView[]>([]);
  const [dbs, setDbs] = useState<ManagedDatabase[]>([]);
  const [uptime, setUptime] = useState<UptimeCheck[]>([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    const [mRes, aRes, dRes, uRes] = await Promise.allSettled([
      apiFetch<HostMetrics>("/api/metrics/host"),
      apiFetch<unknown>("/api/apps"),
      apiFetch<unknown>("/api/databases"),
      apiFetch<unknown>("/api/uptime"),
    ]);
    if (mRes.status === "fulfilled") setMetrics(mRes.value);
    if (aRes.status === "fulfilled") setApps(extractArray<AppView>(aRes.value, ["apps"]));
    if (dRes.status === "fulfilled") setDbs(extractArray<ManagedDatabase>(dRes.value, ["databases"]));
    if (uRes.status === "fulfilled") setUptime(extractArray<UptimeCheck>(uRes.value, ["checks", "uptime"]));
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const formatUptime = (secs: number): string => {
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    return `${d}${t("dashboard.daysShort")} ${h}${t("dashboard.hoursShort")} ${m}${t("dashboard.minsShort")}`;
  };

  const pctClass = (pct: number): string => {
    if (pct >= 88) return "progress-fill err";
    if (pct >= 72) return "progress-fill warn";
    return "progress-fill";
  };

  const memPct =
    metrics && metrics.memory_total_mb > 0
      ? Math.round((metrics.memory_used_mb / metrics.memory_total_mb) * 100)
      : 0;
  const diskPct =
    metrics && metrics.disk_total_gb > 0
      ? Math.round((metrics.disk_used_gb / metrics.disk_total_gb) * 100)
      : 0;

  const runningApps = apps.filter((a) => Boolean(a.upstream)).length;
  const activeDbs = dbs.filter((d) => d.status === "running" || d.status === "active").length;
  const upChecks = uptime.filter((u) => (u.status || u.last_status) === "up").length;

  const handleQuickDeploy = async (app: AppView) => {
    try {
      const res = await apiJson<{ deployment_id: number }>("POST", `/api/apps/${app.id}/deploy`);
      pushToast("success", t("apps.deployQueued", { id: res.deployment_id }));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleLifecycle = async (app: AppView, action: "start" | "stop") => {
    try {
      await apiJson("POST", `/api/apps/${app.id}/${action}`);
      pushToast("success", action === "start" ? t("apps.containerStarted") : t("apps.containerStopped"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleCardKeyDown = (e: KeyboardEvent, path: string) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onNavigate(path);
    }
  };

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <p class="kicker">CAIS · HOST &amp; RUNTIME</p>
          <h1 class="page-title heading">{t("dashboard.title")}</h1>
          <p class="page-subtitle">{t("dashboard.subtitle")}</p>
        </div>
        <div class="header-actions">
          {readOnly && (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          )}
          <button type="button" class="btn btn-sm" onClick={() => void load()} disabled={loading}>
            <Icon name="refresh" size={14} />
            <span>{t("common.refresh")}</span>
          </button>
          {canCreateApp && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => onNavigate("/apps?novo=1")}>
              <Icon name="plus" size={14} />
              <span>{t("dashboard.newApp")}</span>
            </button>
          )}
        </div>
      </div>

      {metrics ? (
        <section class="card-dark stack" style={{ gap: "20px" }}>
          <div class="row-between" style={{ alignItems: "flex-start" }}>
            <div>
              <p class="kicker">{t("nav.dashboard")}</p>
              <div class="heading" style={{ fontSize: "21px", marginTop: "4px" }}>
                {t("dashboard.cpu")} · {t("dashboard.memory")} · {t("dashboard.disk")}
              </div>
            </div>
            <div class="hero-meta">
              <div class="kpi-label" style={{ marginBottom: "2px" }}>
                {t("dashboard.uptime")}
              </div>
              <div class="mono tabular-nums" style={{ fontSize: "15px", fontWeight: 600 }}>
                {formatUptime(metrics.uptime_secs)}
              </div>
            </div>
          </div>

          <div
            class="grid-3"
            style={{
              gap: "20px",
              paddingTop: "16px",
              borderTop: "1px solid var(--card-dark-line)",
              alignItems: "end",
            }}
          >
            <div>
              <div class="kpi-label">{t("dashboard.cpu")}</div>
              <div class="kpi-value tabular-nums" style={{ fontSize: "40px" }}>
                {metrics.cpu_pct.toFixed(1)}%
              </div>
              <div class="progress-track">
                <div
                  class={pctClass(metrics.cpu_pct)}
                  style={{ width: `${Math.min(100, metrics.cpu_pct)}%` }}
                />
              </div>
            </div>

            <div>
              <div class="kpi-label">{t("dashboard.memory")}</div>
              <div class="kpi-value tabular-nums" style={{ fontSize: "25px" }}>
                {memPct}%
              </div>
              <div class="kpi-sub mono tabular-nums">
                {metrics.memory_used_mb} / {metrics.memory_total_mb} MB
              </div>
              <div class="progress-track">
                <div class={pctClass(memPct)} style={{ width: `${Math.min(100, memPct)}%` }} />
              </div>
            </div>

            <div>
              <div class="kpi-label">{t("dashboard.disk")}</div>
              <div class="kpi-value tabular-nums" style={{ fontSize: "25px" }}>
                {diskPct}%
              </div>
              <div class="kpi-sub mono tabular-nums">
                {metrics.disk_used_gb.toFixed(1)} / {metrics.disk_total_gb.toFixed(1)} GB
              </div>
              <div class="progress-track">
                <div class={pctClass(diskPct)} style={{ width: `${Math.min(100, diskPct)}%` }} />
              </div>
            </div>
          </div>
        </section>
      ) : (
        !loading && <div class="notice">{t("dashboard.noMetrics")}</div>
      )}

      <div class="grid-3">
        <div
          role="button"
          tabIndex={0}
          class="card card-interactive row-between"
          onClick={() => onNavigate("/apps")}
          onKeyDown={(e) => handleCardKeyDown(e, "/apps")}
        >
          <div>
            <div class="kpi-label">{t("dashboard.appsCard")}</div>
            <div class="kpi-value tabular-nums" style={{ fontSize: "32px" }}>
              {apps.length}
            </div>
            <div class="kpi-sub tabular-nums">
              {t("dashboard.appsRunning", { running: runningApps, total: apps.length })}
            </div>
          </div>
          <Icon name="apps" size={22} />
        </div>

        <div
          role="button"
          tabIndex={0}
          class="card card-interactive row-between"
          onClick={() => onNavigate("/databases")}
          onKeyDown={(e) => handleCardKeyDown(e, "/databases")}
        >
          <div>
            <div class="kpi-label">{t("dashboard.databasesCard")}</div>
            <div class="kpi-value tabular-nums" style={{ fontSize: "24px" }}>
              {dbs.length}
            </div>
            <div class="kpi-sub tabular-nums">
              {t("dashboard.databasesActive", { active: activeDbs, total: dbs.length })}
            </div>
          </div>
          <Icon name="database" size={20} />
        </div>

        <div
          role="button"
          tabIndex={0}
          class="card card-interactive row-between"
          onClick={() => onNavigate("/alerts")}
          onKeyDown={(e) => handleCardKeyDown(e, "/alerts")}
        >
          <div>
            <div class="kpi-label">{t("dashboard.uptimeCard")}</div>
            <div class="kpi-value tabular-nums" style={{ fontSize: "24px" }}>
              {uptime.length}
            </div>
            <div class="kpi-sub tabular-nums">
              {t("dashboard.uptimeHealthy", { up: upChecks, total: uptime.length })}
            </div>
          </div>
          <Icon name="alert" size={20} />
        </div>
      </div>

      <div class="card">
        <p class="kicker" style={{ marginBottom: "10px" }}>
          {t("dashboard.quickActions")}
        </p>
        <div class="row">
          {canCreateApp && (
            <button type="button" class="btn btn-sm" onClick={() => onNavigate("/apps?novo=1")}>
              <Icon name="plus" size={14} />
              <span>{t("dashboard.newApp")}</span>
            </button>
          )}
          {canCreateDb && (
            <button type="button" class="btn btn-sm" onClick={() => onNavigate("/databases")}>
              <Icon name="database" size={14} />
              <span>{t("dashboard.newDatabase")}</span>
            </button>
          )}
          {canDeployTpl && (
            <button type="button" class="btn btn-sm" onClick={() => onNavigate("/templates")}>
              <Icon name="catalog" size={14} />
              <span>{t("dashboard.openCatalog")}</span>
            </button>
          )}
          <a href="/status" target="_blank" rel="noopener noreferrer" class="btn btn-sm">
            <Icon name="external" size={14} />
            <span>{t("nav.statusPage")}</span>
          </a>
        </div>
      </div>

      <div class="card">
        <div class="row-between" style={{ marginBottom: "14px" }}>
          <div>
            <p class="kicker">{t("nav.apps")}</p>
            <h2 class="card-title heading" style={{ margin: "3px 0 0", fontSize: "19px" }}>
              {t("dashboard.recentApps")}
            </h2>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => onNavigate("/apps")}>
            {t("dashboard.viewAllApps")}
          </button>
        </div>

        {apps.length === 0 ? (
          <p class="muted" style={{ margin: 0 }}>
            {loading ? t("common.loading") : t("dashboard.noApps")}
          </p>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>{t("common.name")}</th>
                  <th>{t("apps.domainColumn")}</th>
                  <th>{t("common.status")}</th>
                  <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {apps.slice(0, 8).map((app) => {
                  const tone = app.upstream ? "ok" : app.container ? "warn" : "neutral";
                  const statusLabel = app.upstream
                    ? t("apps.statusRunning")
                    : app.container
                      ? t("apps.statusStopped")
                      : t("apps.statusPending");

                  const rowLines: ActionMenuLine[] = [
                    {
                      id: "details",
                      label: t("apps.tabGeneral"),
                      hint: app.name,
                      icon: <Icon name="apps" size={14} />,
                      onSelect: () => onNavigate(`/apps/${app.id}`),
                    },
                    ...(canUpdateApp
                      ? [
                          {
                            id: "deploy",
                            label: t("apps.deployNow"),
                            icon: <Icon name="rocket" size={14} />,
                            onSelect: () => void handleQuickDeploy(app),
                          } as ActionMenuLine,
                        ]
                      : []),
                    {
                      id: "logs",
                      label: t("apps.tabLogs"),
                      icon: <Icon name="logs" size={14} />,
                      onSelect: () => onNavigate(`/apps/${app.id}?tab=logs`),
                    },
                  ];

                  if (app.container && canUpdateApp) {
                    rowLines.push({
                      id: "toggle",
                      label: app.upstream ? t("apps.stop") : t("apps.start"),
                      icon: <Icon name={app.upstream ? "stop" : "play"} size={14} />,
                      onSelect: () => void handleLifecycle(app, app.upstream ? "stop" : "start"),
                    });
                  }

                  if (app.primary_domain) {
                    rowLines.push(
                      { kind: "separator", id: `sep-url-${app.id}` },
                      {
                        id: "open-url",
                        label: app.primary_domain,
                        hint: `https://${app.primary_domain}`,
                        icon: <Icon name="external" size={14} />,
                        onSelect: () =>
                          window.open(`https://${app.primary_domain}`, "_blank", "noopener,noreferrer"),
                      },
                    );
                  }

                  return (
                    <tr key={app.id}>
                      <td>
                        <a
                          href={`/apps/${app.id}`}
                          style={{ fontWeight: 650 }}
                          onClick={(e) => {
                            e.preventDefault();
                            onNavigate(`/apps/${app.id}`);
                          }}
                        >
                          {app.name}
                        </a>
                        <div class="muted mono tabular-nums" style={{ fontSize: "11.5px" }}>
                          {app.latest_deployment_id
                            ? t("dashboard.latestDeploy", { id: app.latest_deployment_id })
                            : t("dashboard.noDeploysYet")}
                        </div>
                      </td>
                      <td class="mono" style={{ fontSize: "12.5px" }}>
                        {app.primary_domain ? (
                          <a href={`https://${app.primary_domain}`} target="_blank" rel="noopener noreferrer">
                            {app.primary_domain}
                          </a>
                        ) : (
                          <span class="muted">{t("common.none")}</span>
                        )}
                      </td>
                      <td>
                        <StatusBadge tone={tone} label={statusLabel} />
                      </td>
                      <td>
                        <div class="row" style={{ gap: "6px", justifyContent: "flex-end" }}>
                          {canUpdateApp && (
                            <button
                              type="button"
                              class="btn btn-sm"
                              onClick={() => void handleQuickDeploy(app)}
                            >
                              <Icon name="rocket" size={13} />
                              <span>{t("dashboard.deployBtn")}</span>
                            </button>
                          )}
                          <ActionMenu
                            ariaLabel={`${t("common.actions")} · ${app.name}`}
                            align="end"
                            width={236}
                            lines={rowLines}
                          >
                            {() => <Icon name="moreVertical" size={15} />}
                          </ActionMenu>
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
