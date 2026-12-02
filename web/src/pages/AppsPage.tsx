import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { AppView, BuildPack, ClusterNode, Environment, Project } from "../types";

export function AppsPage({ onNavigate }: { onNavigate: (path: string) => void }): JSX.Element {
  const { t } = useI18n();
  const [apps, setApps] = useState<AppView[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [envsByProject, setEnvsByProject] = useState<Record<number, Environment[]>>({});
  const [projectFilter, setProjectFilter] = useState<string>("");
  const [envFilter, setEnvFilter] = useState<string>("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);

  const [createAppOpen, setCreateAppOpen] = useState(false);
  const [createProjOpen, setCreateProjOpen] = useState(false);
  const [createEnvOpen, setCreateEnvOpen] = useState(false);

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

  const load = useCallback(async () => {
    setLoading(true);
    const [aRes, pRes, nRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/apps"),
      apiFetch<unknown>("/api/projects"),
      apiFetch<unknown>("/api/nodes"),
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

  const handleToggleContainer = async (app: AppView, action: "start" | "stop") => {
    try {
      await apiJson("POST", `/api/apps/${app.id}/${action}`);
      pushToast("success", action === "start" ? t("apps.containerStarted") : t("apps.containerStopped"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("apps.title")}</h1>
          <p class="page-subtitle">{t("apps.subtitle")}</p>
        </div>
        <div class="header-actions">
          <button type="button" class="btn btn-sm" onClick={() => setCreateProjOpen(true)}>
            <Icon name="folder" size={14} />
            <span>{t("apps.newProject")}</span>
          </button>
          {projects.length > 0 && (
            <button type="button" class="btn btn-sm" onClick={() => setCreateEnvOpen(true)}>
              <Icon name="plus" size={14} />
              <span>{t("apps.newEnv")}</span>
            </button>
          )}
          <button type="button" class="btn btn-primary btn-sm" onClick={() => setCreateAppOpen(true)}>
            <Icon name="plus" size={14} />
            <span>{t("apps.newApp")}</span>
          </button>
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
            <div style={{ flex: "1 1 160px" }}>
              <select
                class="select"
                value={projectFilter}
                onChange={(e) => {
                  setProjectFilter((e.target as HTMLSelectElement).value);
                  setEnvFilter("");
                }}
              >
                <option value="">{t("apps.allProjects")}</option>
                {projects.map((p) => (
                  <option key={p.id} value={String(p.id)}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
          )}
          {visibleEnvs.length > 0 && (
            <div style={{ flex: "1 1 160px" }}>
              <select
                class="select"
                value={envFilter}
                onChange={(e) => setEnvFilter((e.target as HTMLSelectElement).value)}
              >
                <option value="">{t("apps.allEnvs")}</option>
                {visibleEnvs.map((env) => (
                  <option key={env.id} value={String(env.id)}>
                    {env.name}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </div>

      {filteredApps.length === 0 ? (
        <div class="empty-state">
          <Icon name="apps" size={28} />
          <h3>{loading ? t("common.loading") : t("apps.emptyTitle")}</h3>
          {!loading && <p>{t("apps.emptyDesc")}</p>}
          {!loading && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setCreateAppOpen(true)}>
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
                <th>{t("common.actions")}</th>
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
                      <div class="muted mono" style={{ fontSize: "11.5px" }}>
                        {app.build_pack || app.source_kind}
                        {app.port ? ` :${app.port}` : ""}
                      </div>
                    </td>
                    <td class="mono" style={{ fontSize: "12px", maxWidth: "280px", overflow: "hidden", textOverflow: "ellipsis" }}>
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
                      <div class="row" style={{ gap: "6px" }}>
                        <button type="button" class="btn btn-sm" onClick={() => void handleDeploy(app)}>
                          <Icon name="rocket" size={13} />
                          <span>{t("apps.deployNow")}</span>
                        </button>
                        {app.container && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-sm"
                            onClick={() => void handleToggleContainer(app, app.upstream ? "stop" : "start")}
                          >
                            <Icon name={app.upstream ? "stop" : "play"} size={13} />
                            <span>{app.upstream ? t("apps.stop") : t("apps.start")}</span>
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

      <Modal open={createAppOpen} title={t("apps.createTitle")} onClose={() => setCreateAppOpen(false)}>
        <form class="stack" onSubmit={handleCreateApp}>
          <div class="field">
            <label class="field-label">{t("apps.appName")}</label>
            <input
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
              <label class="field-label">{t("apps.selectEnv")}</label>
              <select
                class="select"
                value={envId}
                onChange={(e) => setEnvId((e.target as HTMLSelectElement).value)}
              >
                <option value="">{t("common.none")}</option>
                {allEnvs.map((env) => (
                  <option key={env.id} value={String(env.id)}>
                    {env.projectName} / {env.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("apps.sourceType")}</label>
              <select
                class="select"
                value={sourceType}
                onChange={(e) => {
                  const val = (e.target as HTMLSelectElement).value as "git" | "image" | "compose";
                  setSourceType(val);
                  if (val === "image") setBuildPack("image");
                  else if (val === "compose") setBuildPack("compose");
                  else if (buildPack === "image" || buildPack === "compose") setBuildPack("auto");
                }}
              >
                <option value="git">{t("apps.sourceGit")}</option>
                <option value="image">{t("apps.sourceImage")}</option>
                <option value="compose">{t("apps.sourceCompose")}</option>
              </select>
            </div>
            <div class="field">
              <label class="field-label">{t("apps.buildPack")}</label>
              <select
                class="select"
                value={buildPack}
                onChange={(e) => setBuildPack((e.target as HTMLSelectElement).value as BuildPack)}
              >
                <option value="auto">{t("apps.packAuto")}</option>
                <option value="dockerfile">{t("apps.packDockerfile")}</option>
                <option value="compose">{t("apps.packCompose")}</option>
                <option value="railpack">{t("apps.packRailpack")}</option>
                <option value="static">{t("apps.packStatic")}</option>
                <option value="image">{t("apps.packImage")}</option>
              </select>
            </div>
          </div>

          {sourceType === "git" ? (
            <>
              <div class="field">
                <label class="field-label">{t("apps.gitUrl")}</label>
                <input
                  class="input mono"
                  required
                  placeholder="https://github.com/org/repo"
                  value={gitUrl}
                  onInput={(e) => setGitUrl((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="grid-2">
                <div class="field">
                  <label class="field-label">{t("apps.gitRef")}</label>
                  <input
                    class="input mono"
                    value={gitRef}
                    onInput={(e) => setGitRef((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label">{t("apps.gitToken")}</label>
                  <input
                    class="input mono"
                    type="password"
                    value={gitToken}
                    onInput={(e) => setGitToken((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <label class="checkbox-row">
                <input
                  type="checkbox"
                  checked={autoDeploy}
                  onChange={(e) => setAutoDeploy((e.target as HTMLInputElement).checked)}
                />
                <span>{t("apps.autoDeploy")}</span>
              </label>
            </>
          ) : sourceType === "image" ? (
            <div class="field">
              <label class="field-label">{t("apps.imageRef")}</label>
              <input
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
              <label class="field-label">{t("appGeneral.composeYaml")}</label>
              <textarea
                class="textarea mono"
                value={composeYaml}
                onInput={(e) => setComposeYaml((e.target as HTMLTextAreaElement).value)}
              />
            </div>
          )}

          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("apps.port")}</label>
              <input
                class="input mono"
                type="number"
                min={1}
                max={65535}
                placeholder="3000"
                value={port}
                onInput={(e) => setPort((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("apps.domain")}</label>
              <input
                class="input mono"
                placeholder={t("appDomains.domainPlaceholder")}
                value={domain}
                onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          {nodes.length > 0 && (
            <div class="field">
              <label class="field-label">{t("appGeneral.executionNode")}</label>
              <select
                class="select"
                value={nodeId}
                onChange={(e) => setNodeId((e.target as HTMLSelectElement).value)}
              >
                <option value="">{t("appGeneral.localNode")}</option>
                {nodes.map((n) => (
                  <option key={n.id} value={String(n.id)}>
                    {n.name} ({n.role})
                  </option>
                ))}
              </select>
            </div>
          )}

          {sourceType === "git" && (
            <label class="checkbox-row">
              <input
                type="checkbox"
                checked={prPreviews}
                onChange={(e) => setPrPreviews((e.target as HTMLInputElement).checked)}
              />
              <span>{t("appGeneral.prPreviews")}</span>
            </label>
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
            <label class="field-label">{t("apps.projectName")}</label>
            <input
              class="input"
              required
              value={projName}
              onInput={(e) => setProjName((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("apps.projectDesc")}</label>
            <input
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
            <label class="field-label">{t("apps.selectProject")}</label>
            <select
              class="select"
              value={newEnvProjId}
              onChange={(e) => setNewEnvProjId((e.target as HTMLSelectElement).value)}
            >
              {projects.map((p) => (
                <option key={p.id} value={String(p.id)}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div class="field">
            <label class="field-label">{t("apps.envName")}</label>
            <input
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
    </div>
  );
}
