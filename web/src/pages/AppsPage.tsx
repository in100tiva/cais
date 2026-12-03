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
import { Modal } from "../components/Modal";
import { ImportAppModal } from "../components/import/ImportAppModal";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, BuildPack, ClusterNode, Environment, Project, UserInfo } from "../types";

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

  const [createAppOpen, setCreateAppOpen] = useState(false);
  // `/apps?novo=1` (botão da Visão Geral) abre direto no import.
  const [importOpen, setImportOpen] = useState(() => new URLSearchParams(window.location.search).has("novo"));
  const fecharImport = () => {
    setImportOpen(false);
    // Sem isto, recarregar a página reabriria o import.
    if (window.location.search) window.history.replaceState(null, "", window.location.pathname);
  };
  const [createProjOpen, setCreateProjOpen] = useState(false);
  const [createEnvOpen, setCreateEnvOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AppView | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Create App form
  const [name, setName] = useState("");
  const [sourceType, setSourceType] = useState<"git" | "image" | "compose">("git");
  const [gitUrl, setGitUrl] = useState("");
  const [gitRef, setGitRef] = useState("main");
  const [gitToken, setGitToken] = useState("");
  const [autoDeploy, setAutoDeploy] = useState(false);
  const [imageRef, setImageRef] = useState("");
  const [buildPack, setBuildPack] = useState<BuildPack>("auto");
  const [composeYaml, setComposeYaml] = useState("");
  const [port, setPort] = useState("");
  const [domain, setDomain] = useState("");
  const [envId, setEnvId] = useState("");
  const [nodeId, setNodeId] = useState("");
  const [prPreviews, setPrPreviews] = useState(false);
  const [nodes, setNodes] = useState<ClusterNode[]>([]);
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

  const canReadNodes = hasPerm(user, "nodes", "read");

  const load = useCallback(async () => {
    setLoading(true);
    const [aRes, pRes, nRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/apps"),
      apiFetch<unknown>("/api/projects"),
      canReadNodes ? apiFetch<unknown>("/api/nodes") : Promise.resolve([]),
    ]);
    if (aRes.status === "fulfilled") {
      setApps(extractArray<AppView>(aRes.value, ["apps"]));
    }
    if (nRes.status === "fulfilled") {
      setNodes(extractArray<ClusterNode>(nRes.value, ["nodes"]));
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
  }, [canReadNodes, loadEnvsFor, newEnvProjId]);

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
        (a.domain || "").toLowerCase().includes(q);
      if (!hit) return false;
    }
    return true;
  });

  const handleCreateApp = async (e: Event) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        build_pack: buildPack,
      };
      if (sourceType === "git") {
        payload.git_url = gitUrl.trim();
        if (gitRef.trim()) payload.git_ref = gitRef.trim();
        if (gitToken.trim()) payload.git_token = gitToken.trim();
        if (autoDeploy) payload.auto_deploy = true;
      } else if (sourceType === "image") {
        payload.image = imageRef.trim();
      } else if (sourceType === "compose") {
        payload.build_pack = "compose";
        payload.compose_yaml = composeYaml;
      }
      if (buildPack === "compose" && composeYaml.trim()) {
        payload.compose_yaml = composeYaml;
      }
      if (port.trim()) payload.port = Number(port);
      if (domain.trim()) payload.domain = domain.trim();
      if (envId) payload.environment_id = Number(envId);
      if (nodeId) payload.node_id = Number(nodeId);
      if (sourceType === "git" && prPreviews) payload.pr_previews_enabled = true;

      const created = await apiJson<AppView>("POST", "/api/apps", payload);
      pushToast("success", t("common.created"));
      setCreateAppOpen(false);
      setName("");
      setGitUrl("");
      setGitToken("");
      setImageRef("");
      setComposeYaml("");
      setPort("");
      setDomain("");
      onNavigate(`/apps/${created.id}`);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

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

  const createEnvOptions: SelectOption[] = [
    { value: "", label: t("common.none") },
    ...allEnvs.map((env) => ({
      value: String(env.id),
      label: `${env.projectName} / ${env.name}`,
    })),
  ];

  const sourceTypeOptions: SelectOption[] = [
    { value: "git", label: t("apps.sourceGit") },
    { value: "image", label: t("apps.sourceImage") },
    { value: "compose", label: t("apps.sourceCompose") },
  ];

  const buildPackOptions: SelectOption[] = [
    { value: "auto", label: t("apps.packAuto") },
    { value: "dockerfile", label: t("apps.packDockerfile") },
    { value: "compose", label: t("apps.packCompose") },
    { value: "railpack", label: t("apps.packRailpack") },
    { value: "static", label: t("apps.packStatic") },
    { value: "image", label: t("apps.packImage") },
  ];

  const nodeOptions: SelectOption[] = [
    { value: "", label: t("appGeneral.localNode") },
    ...nodes.map((n) => ({
      value: String(n.id),
      label: n.name,
      hint: n.role,
    })),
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
          <h1 class="page-title serif-title">{t("apps.title")}</h1>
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
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setImportOpen(true)}>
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
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setImportOpen(true)}>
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
                <th>{t("apps.domain")}</th>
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
                    onSelect: () => onNavigate(`/apps/${app.id}?tab=logs`),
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

                if (app.domain) {
                  actionLines.push(
                    { kind: "separator", id: `sep-url-${app.id}` },
                    {
                      id: "open-url",
                      label: app.domain,
                      hint: `https://${app.domain}`,
                      icon: <Icon name="external" size={14} />,
                      onSelect: () =>
                        window.open(`https://${app.domain}`, "_blank", "noopener,noreferrer"),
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

      <ImportAppModal
        open={importOpen && canCreateApp}
        onClose={fecharImport}
        onNavigate={onNavigate}
        onManual={() => {
          fecharImport();
          setCreateAppOpen(true);
        }}
      />

      <Modal open={createAppOpen} title={t("apps.createTitle")} onClose={() => setCreateAppOpen(false)}>
        <form class="stack" onSubmit={handleCreateApp}>
          <div class="field">
            <label class="field-label" for={`${baseId}-app-name`}>
              {t("apps.appName")}
            </label>
            <input
              id={`${baseId}-app-name`}
              class="input mono"
              required
              placeholder="api-web"
              value={name}
              onInput={(e) => setName((e.target as HTMLInputElement).value)}
            />
            <span class="field-hint">{t("apps.appNameHint")}</span>
          </div>

          {allEnvs.length > 0 && (
            <div class="field">
              <label id={`${baseId}-env-lbl`} class="field-label">
                {t("apps.selectEnv")}
              </label>
              <SelectMenu
                id={`${baseId}-env`}
                value={envId}
                options={createEnvOptions}
                onChange={setEnvId}
                ariaLabelledBy={`${baseId}-env-lbl`}
                searchable={createEnvOptions.length >= 8}
              />
            </div>
          )}

          <div class="grid-2">
            <div class="field">
              <label id={`${baseId}-source-lbl`} class="field-label">
                {t("apps.sourceType")}
              </label>
              <SelectMenu
                id={`${baseId}-source`}
                value={sourceType}
                options={sourceTypeOptions}
                onChange={(val) => {
                  const next = val as "git" | "image" | "compose";
                  setSourceType(next);
                  if (next === "image") setBuildPack("image");
                  else if (next === "compose") setBuildPack("compose");
                  else if (buildPack === "image" || buildPack === "compose") setBuildPack("auto");
                }}
                ariaLabelledBy={`${baseId}-source-lbl`}
              />
            </div>
            <div class="field">
              <label id={`${baseId}-pack-lbl`} class="field-label">
                {t("apps.buildPack")}
              </label>
              <SelectMenu
                id={`${baseId}-pack`}
                value={buildPack}
                options={buildPackOptions}
                onChange={(val) => setBuildPack(val as BuildPack)}
                ariaLabelledBy={`${baseId}-pack-lbl`}
              />
            </div>
          </div>

          {sourceType === "git" ? (
            <>
              <div class="field">
                <label class="field-label" for={`${baseId}-git-url`}>
                  {t("apps.gitUrl")}
                </label>
                <input
                  id={`${baseId}-git-url`}
                  class="input mono"
                  required
                  placeholder="https://github.com/org/repo"
                  value={gitUrl}
                  onInput={(e) => setGitUrl((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="grid-2">
                <div class="field">
                  <label class="field-label" for={`${baseId}-git-ref`}>
                    {t("apps.gitRef")}
                  </label>
                  <input
                    id={`${baseId}-git-ref`}
                    class="input mono"
                    value={gitRef}
                    onInput={(e) => setGitRef((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for={`${baseId}-git-token`}>
                    {t("apps.gitToken")}
                  </label>
                  <input
                    id={`${baseId}-git-token`}
                    class="input mono"
                    type="password"
                    value={gitToken}
                    onInput={(e) => setGitToken((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <Toggle
                id={`${baseId}-auto-deploy`}
                checked={autoDeploy}
                onChange={setAutoDeploy}
                label={t("apps.autoDeploy")}
              />
            </>
          ) : sourceType === "image" ? (
            <div class="field">
              <label class="field-label" for={`${baseId}-image-ref`}>
                {t("apps.imageRef")}
              </label>
              <input
                id={`${baseId}-image-ref`}
                class="input mono"
                required
                placeholder="nginx:alpine"
                value={imageRef}
                onInput={(e) => setImageRef((e.target as HTMLInputElement).value)}
              />
            </div>
          ) : null}

          {(buildPack === "compose" || sourceType === "compose") && (
            <div class="field">
              <label class="field-label" for={`${baseId}-compose-yaml`}>
                {t("appGeneral.composeYaml")}
              </label>
              <textarea
                id={`${baseId}-compose-yaml`}
                class="textarea mono"
                value={composeYaml}
                onInput={(e) => setComposeYaml((e.target as HTMLTextAreaElement).value)}
              />
            </div>
          )}

          <div class="grid-2">
            <div class="field">
              <label class="field-label" for={`${baseId}-port`}>
                {t("apps.port")}
              </label>
              <input
                id={`${baseId}-port`}
                class="input mono tabular-nums"
                type="number"
                min={1}
                max={65535}
                placeholder="3000"
                value={port}
                onInput={(e) => setPort((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label" for={`${baseId}-domain`}>
                {t("apps.domain")}
              </label>
              <input
                id={`${baseId}-domain`}
                class="input mono"
                placeholder={t("appDomains.domainPlaceholder")}
                value={domain}
                onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          {nodes.length > 0 && (
            <div class="field">
              <label id={`${baseId}-node-lbl`} class="field-label">
                {t("appGeneral.executionNode")}
              </label>
              <SelectMenu
                id={`${baseId}-node`}
                value={nodeId}
                options={nodeOptions}
                onChange={setNodeId}
                ariaLabelledBy={`${baseId}-node-lbl`}
                searchable={nodeOptions.length >= 8}
              />
            </div>
          )}

          {sourceType === "git" && (
            <Toggle
              id={`${baseId}-pr-previews`}
              checked={prPreviews}
              onChange={setPrPreviews}
              label={t("appGeneral.prPreviews")}
            />
          )}

          <div class="row" style={{ justifyContent: "flex-end", marginTop: "8px" }}>
            <button type="button" class="btn" onClick={() => setCreateAppOpen(false)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary" disabled={submitting}>
              {submitting ? t("common.creating") : t("common.create")}
            </button>
          </div>
        </form>
      </Modal>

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

      <Modal
        open={Boolean(deleteTarget)}
        title={t("common.delete")}
        onClose={() => !deleting && setDeleteTarget(null)}
      >
        <div class="stack">
          <p style={{ margin: 0 }}>
            {t("apps.deleteConfirm", { name: deleteTarget?.name || "" })}
          </p>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button
              type="button"
              class="btn"
              disabled={deleting}
              onClick={() => setDeleteTarget(null)}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={deleting}
              onClick={() => void handleDeleteApp()}
            >
              <Icon name="trash" size={14} />
              <span>{t("common.delete")}</span>
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
