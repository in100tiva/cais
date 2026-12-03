import { useCallback, useEffect, useId, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import {
  ActionMenu,
  SelectMenu,
  type ActionMenuLine,
  type SelectOption,
} from "../components/dropdown";
import { Icon } from "../components/Icon";
import { DeleteAppDialog } from "../components/DeleteAppDialog";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, Environment, Project, UserInfo } from "../types";

export function AppsPage({
  user,
  onNavigate,
}: {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const canCreateApp = hasPerm(user, "apps", "create");
  const canCreateProj = hasPerm(user, "projects", "create");
  const canUpdateApp = hasPerm(user, "apps", "update");
  const canDeleteApp = hasPerm(user, "apps", "delete");
  const readOnly = isReadOnlyRole(user);
  const baseId = useId();
  const [apps, setApps] = useState<AppView[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [envsByProject, setEnvsByProject] = useState<Record<number, Environment[]>>({});
  const [projectFilter, setProjectFilter] = useState<string>("");
  const [envFilter, setEnvFilter] = useState<string>("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);

  const [createProjOpen, setCreateProjOpen] = useState(false);
  const [createEnvOpen, setCreateEnvOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AppView | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [submitting, setSubmitting] = useState(false);

  // Create Project / Env form
  const [projName, setProjName] = useState("");
  const [projDesc, setProjDesc] = useState("");
  const [newEnvProjId, setNewEnvProjId] = useState("");
  const [newEnvName, setNewEnvName] = useState("production");

  const loadEnvsFor = useCallback(async (projList: Project[]) => {
    const entries = await Promise.allSettled(
      projList.map(async (p) => {
        const res = await apiFetch<unknown>(`/api/projects/${p.id}/environments`);
        return [p.id, extractArray<Environment>(res, ["environments"])] as const;
      }),
    );
    const map: Record<number, Environment[]> = {};
    for (const r of entries) {
      if (r.status === "fulfilled") {
        map[r.value[0]] = r.value[1];
      }
    }
    setEnvsByProject(map);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    const [aRes, pRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/apps"),
      apiFetch<unknown>("/api/projects"),
    ]);
    if (aRes.status === "fulfilled") {
      setApps(extractArray<AppView>(aRes.value, ["apps"]));
    }
    if (pRes.status === "fulfilled") {
      const projList = extractArray<Project>(pRes.value, ["projects"]);
      setProjects(projList);
      if (projList.length > 0 && !newEnvProjId) {
        setNewEnvProjId(String(projList[0].id));
      }
      await loadEnvsFor(projList);
    }
    setLoading(false);
  }, [loadEnvsFor, newEnvProjId]);

  useEffect(() => {
    void load();
  }, [load]);

  const allEnvs: Array<Environment & { projectName: string }> = projects.flatMap((p) =>
    (envsByProject[p.id] || []).map((e) => ({ ...e, projectName: p.name })),
  );

  const visibleEnvs = projectFilter
    ? envsByProject[Number(projectFilter)] || []
    : allEnvs;

  const filteredApps = apps.filter((a) => {
    if (envFilter && String(a.environment_id || "") !== envFilter) return false;
    if (projectFilter && !envFilter) {
      const projEnvIds = new Set((envsByProject[Number(projectFilter)] || []).map((e) => e.id));
      if (!a.environment_id || !projEnvIds.has(a.environment_id)) return false;
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      const hit =
        a.name.toLowerCase().includes(q) ||
        a.source.toLowerCase().includes(q) ||
        (a.primary_domain || "").toLowerCase().includes(q);
      if (!hit) return false;
    }
    return true;
  });

  const handleCreateProject = async (e: Event) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await apiJson("POST", "/api/projects", {
        name: projName.trim(),
        description: projDesc.trim() || undefined,
      });
      pushToast("success", t("common.created"));
      setCreateProjOpen(false);
      setProjName("");
      setProjDesc("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateEnv = async (e: Event) => {
    e.preventDefault();
    if (!newEnvProjId) return;
    setSubmitting(true);
    try {
      await apiJson("POST", `/api/projects/${newEnvProjId}/environments`, {
        name: newEnvName.trim(),
      });
      pushToast("success", t("common.created"));
      setCreateEnvOpen(false);
      setNewEnvName("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleDeploy = async (app: AppView) => {
    try {
      const res = await apiJson<{ deployment_id: number }>("POST", `/api/apps/${app.id}/deploy`);
      pushToast("success", t("apps.deployQueued", { id: res.deployment_id }));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleLifecycle = async (app: AppView, action: "start" | "stop" | "restart") => {
    try {
      await apiJson("POST", `/api/apps/${app.id}/${action}`);
      const msg =
        action === "start"
          ? t("apps.containerStarted")
          : action === "stop"
            ? t("apps.containerStopped")
            : t("apps.containerRestarted");
      pushToast("success", msg);
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteApp = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiJson("DELETE", `/api/apps/${deleteTarget.id}`);
      pushToast("success", t("common.deleted"));
      setDeleteTarget(null);
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setDeleting(false);
    }
  };

  const projectFilterOptions: SelectOption[] = [
    { value: "", label: t("apps.allProjects") },
    ...projects.map((p) => ({ value: String(p.id), label: p.name })),
  ];

  const envFilterOptions: SelectOption[] = [
    { value: "", label: t("apps.allEnvs") },
    ...visibleEnvs.map((env) => ({ value: String(env.id), label: env.name })),
  ];

  const newEnvProjOptions: SelectOption[] = projects.map((p) => ({
    value: String(p.id),
    label: p.name,
  }));

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <p class="kicker">GIT · DOCKER · COMPOSE</p>
          <h1 class="page-title heading">{t("apps.title")}</h1>
          <p class="page-subtitle">{t("apps.subtitle")}</p>
        </div>
        <div class="header-actions">
          {readOnly && (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          )}
          {canCreateProj && (
            <button type="button" class="btn btn-sm" onClick={() => setCreateProjOpen(true)}>
              <Icon name="folder" size={14} />
              <span>{t("apps.newProject")}</span>
            </button>
          )}
          {canCreateProj && projects.length > 0 && (
            <button type="button" class="btn btn-sm" onClick={() => setCreateEnvOpen(true)}>
              <Icon name="plus" size={14} />
              <span>{t("apps.newEnv")}</span>
            </button>
          )}
          {canCreateApp && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => onNavigate("/new")}>
              <Icon name="plus" size={14} />
              <span>{t("apps.newApp")}</span>
            </button>
          )}
        </div>
      </div>

      <div class="card">
        <div class="row">
          <div style={{ flex: "2 1 220px" }}>
            <input
              class="input"
              type="search"
              placeholder={t("apps.searchPlaceholder")}
              value={search}
              onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
            />
          </div>
          {projects.length > 0 && (
            <div style={{ flex: "1 1 180px" }}>
              <SelectMenu
                value={projectFilter}
                options={projectFilterOptions}
                onChange={(val) => {
                  setProjectFilter(val);
                  setEnvFilter("");
                }}
                ariaLabel={t("apps.selectProject")}
                placeholder={t("apps.allProjects")}
                size="md"
                searchable={projectFilterOptions.length >= 8}
              />
            </div>
          )}
          {visibleEnvs.length > 0 && (
            <div style={{ flex: "1 1 180px" }}>
              <SelectMenu
                value={envFilter}
                options={envFilterOptions}
                onChange={setEnvFilter}
                ariaLabel={t("apps.selectEnv")}
                placeholder={t("apps.allEnvs")}
                size="md"
                searchable={envFilterOptions.length >= 8}
              />
            </div>
          )}
        </div>
      </div>

      {filteredApps.length === 0 ? (
        <div class="empty-state">
          <Icon name="apps" size={28} />
          <h3>{loading ? t("common.loading") : t("apps.emptyTitle")}</h3>
          {!loading && <p>{t("apps.emptyDesc")}</p>}
          {!loading && canCreateApp && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => onNavigate("/new")}>
              <Icon name="plus" size={14} />
              <span>{t("apps.newApp")}</span>
            </button>
          )}
        </div>
      ) : (
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("apps.sourceType")}</th>
                <th>{t("apps.domainColumn")}</th>
                <th>{t("common.status")}</th>
                <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredApps.map((app) => {
                const tone = app.upstream ? "ok" : app.container ? "warn" : "neutral";
                const statusLabel = app.upstream
                  ? t("apps.statusRunning")
                  : app.container
                    ? t("apps.statusStopped")
                    : t("apps.statusPending");

                const actionLines: ActionMenuLine[] = [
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
                          onSelect: () => void handleDeploy(app),
                        } as ActionMenuLine,
                      ]
                    : []),
                  {
                    id: "logs",
                    label: t("apps.tabLogs"),
                    icon: <Icon name="logs" size={14} />,
                    onSelect: () => onNavigate(`/apps/${app.id}?tab=deployments`),
                  },
                ];

                if (app.container && canUpdateApp) {
                  actionLines.push(
                    {
                      id: "toggle",
                      label: app.upstream ? t("apps.stop") : t("apps.start"),
                      icon: <Icon name={app.upstream ? "stop" : "play"} size={14} />,
                      onSelect: () => void handleLifecycle(app, app.upstream ? "stop" : "start"),
                    },
                    {
                      id: "restart",
                      label: t("apps.restart"),
                      icon: <Icon name="refresh" size={14} />,
                      onSelect: () => void handleLifecycle(app, "restart"),
                    },
                  );
                }

                if (app.primary_domain) {
                  actionLines.push(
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

                if (canDeleteApp) {
                  actionLines.push(
                    { kind: "separator", id: `sep-del-${app.id}` },
                    {
                      id: "delete",
                      label: t("common.delete"),
                      icon: <Icon name="trash" size={14} />,
                      tone: "danger",
                      opensModal: true,
                      onSelect: () => setDeleteTarget(app),
                    },
                  );
                }

                return (
                  <tr key={app.id}>
                    <td>
                      <a
                        href={`/apps/${app.id}`}
                        style={{ fontWeight: 700 }}
                        onClick={(e) => {
                          e.preventDefault();
                          onNavigate(`/apps/${app.id}`);
                        }}
                      >
                        {app.name}
                      </a>
                      <div class="muted mono tabular-nums" style={{ fontSize: "11.5px" }}>
                        {app.build_pack || app.source_kind}
                        {app.port ? ` :${app.port}` : ""}
                      </div>
                    </td>
                    <td
                      class="mono"
                      style={{
                        fontSize: "12px",
                        maxWidth: "280px",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      {app.source}
                      {app.git_ref ? ` (${app.git_ref})` : ""}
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
                          <button type="button" class="btn btn-sm" onClick={() => void handleDeploy(app)}>
                            <Icon name="rocket" size={13} />
                            <span>{t("apps.deployNow")}</span>
                          </button>
                        )}
                        <ActionMenu
                          ariaLabel={`${t("common.actions")} · ${app.name}`}
                          align="end"
                          width={240}
                          lines={actionLines}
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

      <Modal open={createProjOpen} title={t("apps.createProjectTitle")} onClose={() => setCreateProjOpen(false)}>
        <form class="stack" onSubmit={handleCreateProject}>
          <div class="field">
            <label class="field-label" for={`${baseId}-proj-name`}>
              {t("apps.projectName")}
            </label>
            <input
              id={`${baseId}-proj-name`}
              class="input"
              required
              value={projName}
              onInput={(e) => setProjName((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label" for={`${baseId}-proj-desc`}>
              {t("apps.projectDesc")}
            </label>
            <input
              id={`${baseId}-proj-desc`}
              class="input"
              value={projDesc}
              onInput={(e) => setProjDesc((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setCreateProjOpen(false)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary" disabled={submitting}>
              {submitting ? t("common.creating") : t("common.create")}
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={createEnvOpen} title={t("apps.createEnvTitle")} onClose={() => setCreateEnvOpen(false)}>
        <form class="stack" onSubmit={handleCreateEnv}>
          <div class="field">
            <label id={`${baseId}-new-env-proj-lbl`} class="field-label">
              {t("apps.selectProject")}
            </label>
            <SelectMenu
              id={`${baseId}-new-env-proj`}
              value={newEnvProjId}
              options={newEnvProjOptions}
              onChange={setNewEnvProjId}
              ariaLabelledBy={`${baseId}-new-env-proj-lbl`}
              searchable={newEnvProjOptions.length >= 8}
            />
          </div>
          <div class="field">
            <label class="field-label" for={`${baseId}-new-env-name`}>
              {t("apps.envName")}
            </label>
            <input
              id={`${baseId}-new-env-name`}
              class="input"
              required
              value={newEnvName}
              onInput={(e) => setNewEnvName((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setCreateEnvOpen(false)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary" disabled={submitting}>
              {submitting ? t("common.creating") : t("common.create")}
            </button>
          </div>
        </form>
      </Modal>

      <DeleteAppDialog
        open={Boolean(deleteTarget)}
        name={deleteTarget?.name || ""}
        deleting={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleDeleteApp()}
      />
    </div>
  );
}
