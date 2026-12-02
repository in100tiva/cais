import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { AppView, HostMetrics, ManagedDatabase, UptimeCheck } from "../types";

interface DashboardPageProps {
  onNavigate: (path: string) => void;
}

export function DashboardPage({ onNavigate }: DashboardPageProps): JSX.Element {
  const { t } = useI18n();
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

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("dashboard.title")}</h1>
          <p class="page-subtitle">{t("dashboard.subtitle")}</p>
        </div>
        <div class="header-actions">
          <button type="button" class="btn btn-sm" onClick={() => void load()} disabled={loading}>
            <Icon name="refresh" size={14} />
            <span>{t("common.refresh")}</span>
          </button>
          <button type="button" class="btn btn-primary btn-sm" onClick={() => onNavigate("/apps")}>
            <Icon name="plus" size={14} />
            <span>{t("dashboard.newApp")}</span>
          </button>
        </div>
      </div>

      {metrics ? (
        <div class="grid-4">
          <div class="card">
            <div class="kpi-label">{t("dashboard.cpu")}</div>
            <div class="kpi-value">{metrics.cpu_pct.toFixed(1)}%</div>
            <div class="progress-track">
              <div class={pctClass(metrics.cpu_pct)} style={{ width: `${Math.min(100, metrics.cpu_pct)}%` }} />
            </div>
          </div>
          <div class="card">
            <div class="kpi-label">{t("dashboard.memory")}</div>
            <div class="kpi-value">{memPct}%</div>
            <div class="kpi-sub mono">
              {metrics.memory_used_mb} / {metrics.memory_total_mb} MB
            </div>
            <div class="progress-track">
              <div class={pctClass(memPct)} style={{ width: `${Math.min(100, memPct)}%` }} />
            </div>
          </div>
          <div class="card">
            <div class="kpi-label">{t("dashboard.disk")}</div>
            <div class="kpi-value">{diskPct}%</div>
            <div class="kpi-sub mono">
              {metrics.disk_used_gb.toFixed(1)} / {metrics.disk_total_gb.toFixed(1)} GB
            </div>
            <div class="progress-track">
              <div class={pctClass(diskPct)} style={{ width: `${Math.min(100, diskPct)}%` }} />
            </div>
          </div>
          <div class="card">
            <div class="kpi-label">{t("dashboard.uptime")}</div>
            <div class="kpi-value" style={{ fontSize: "21px", paddingTop: "4px" }}>
              {formatUptime(metrics.uptime_secs)}
            </div>
          </div>
        </div>
      ) : (
        !loading && <div class="notice">{t("dashboard.noMetrics")}</div>
      )}

      <div class="grid-3">
        <div class="card row-between" style={{ cursor: "pointer" }} onClick={() => onNavigate("/apps")}>
          <div>
            <div class="kpi-label">{t("dashboard.appsCard")}</div>
            <div class="kpi-value">{apps.length}</div>
            <div class="kpi-sub">{t("dashboard.appsRunning", { running: runningApps, total: apps.length })}</div>
          </div>
          <Icon name="apps" size={22} />
        </div>
        <div class="card row-between" style={{ cursor: "pointer" }} onClick={() => onNavigate("/databases")}>
          <div>
            <div class="kpi-label">{t("dashboard.databasesCard")}</div>
            <div class="kpi-value">{dbs.length}</div>
            <div class="kpi-sub">{t("dashboard.databasesActive", { active: activeDbs, total: dbs.length })}</div>
          </div>
          <Icon name="database" size={22} />
        </div>
        <div class="card row-between" style={{ cursor: "pointer" }} onClick={() => onNavigate("/alerts")}>
          <div>
            <div class="kpi-label">{t("dashboard.uptimeCard")}</div>
            <div class="kpi-value">{uptime.length}</div>
            <div class="kpi-sub">{t("dashboard.uptimeHealthy", { up: upChecks, total: uptime.length })}</div>
          </div>
          <Icon name="alert" size={22} />
        </div>
      </div>

      <div class="card">
        <div class="row-between" style={{ marginBottom: "14px" }}>
          <h2 class="card-title" style={{ margin: 0 }}>
            {t("dashboard.quickActions")}
          </h2>
        </div>
        <div class="row">
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/apps")}>
            <Icon name="plus" size={14} />
            <span>{t("dashboard.newApp")}</span>
          </button>
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/databases")}>
            <Icon name="database" size={14} />
            <span>{t("dashboard.newDatabase")}</span>
          </button>
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/templates")}>
            <Icon name="catalog" size={14} />
            <span>{t("dashboard.openCatalog")}</span>
          </button>
          <a href="/status" target="_blank" rel="noopener noreferrer" class="btn btn-sm">
            <Icon name="external" size={14} />
            <span>{t("nav.statusPage")}</span>
          </a>
        </div>
      </div>

      <div class="card">
        <div class="row-between" style={{ marginBottom: "14px" }}>
          <h2 class="card-title" style={{ margin: 0 }}>
            {t("dashboard.recentApps")}
          </h2>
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
                  <th>{t("apps.domain")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("common.actions")}</th>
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
                        <div class="muted mono" style={{ fontSize: "11.5px" }}>
                          {app.latest_deployment_id
                            ? t("dashboard.latestDeploy", { id: app.latest_deployment_id })
                            : t("dashboard.noDeploysYet")}
                        </div>
                      </td>
                      <td class="mono" style={{ fontSize: "12.5px" }}>
                        {app.domain ? (
                          <a href={`https://${app.domain}`} target="_blank" rel="noopener noreferrer">
                            {app.domain}
                          </a>
                        ) : (
                          <span class="muted">{t("common.none")}</span>
                        )}
                      </td>
                      <td>
                        <StatusBadge tone={tone} label={statusLabel} />
                      </td>
                      <td>
                        <div class="row" style={{ gap: "6px" }}>
                          <button
                            type="button"
                            class="btn btn-sm"
                            onClick={() => void handleQuickDeploy(app)}
                          >
                            <Icon name="rocket" size={13} />
                            <span>{t("dashboard.deployBtn")}</span>
                          </button>
                          <button
                            type="button"
                            class="btn btn-ghost btn-sm"
                            onClick={() => onNavigate(`/apps/${app.id}?tab=logs`)}
                          >
                            <Icon name="logs" size={13} />
                            <span>{t("dashboard.logsBtn")}</span>
                          </button>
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
