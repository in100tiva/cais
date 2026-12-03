import { useEffect, useId, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { hasPerm } from "../lib/rbac";
import type { AppView, BuildPack, ClusterNode, Environment, Project, UserInfo } from "../types";

// Formulário manual de criar app (antes em modal dentro de AppsPage).
export function NewManualPage({
  user,
  onNavigate,
}: {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const canCreateApp = hasPerm(user, "apps", "create");
  const canReadNodes = hasPerm(user, "nodes", "read");
  const baseId = useId();
  const [projects, setProjects] = useState<Project[]>([]);
  const [envsByProject, setEnvsByProject] = useState<Record<number, Environment[]>>({});
  const [nodes, setNodes] = useState<ClusterNode[]>([]);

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
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!canCreateApp) return;
    void (async () => {
      const [pRes, nRes] = await Promise.allSettled([
        apiFetch<unknown>("/api/projects"),
        canReadNodes ? apiFetch<unknown>("/api/nodes") : Promise.resolve([]),
      ]);
      if (nRes.status === "fulfilled") {
        setNodes(extractArray<ClusterNode>(nRes.value, ["nodes"]));
      }
      if (pRes.status === "fulfilled") {
        const projList = extractArray<Project>(pRes.value, ["projects"]);
        setProjects(projList);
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
      }
    })();
  }, [canCreateApp, canReadNodes]);

  const allEnvs: Array<Environment & { projectName: string }> = projects.flatMap((p) =>
    (envsByProject[p.id] || []).map((e) => ({ ...e, projectName: p.name })),
  );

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
      onNavigate(`/apps/${created.id}`);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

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

  const voltar = (
    <button type="button" class="btn btn-ghost btn-sm" onClick={() => onNavigate("/new")}>
      <Icon name="back" size={14} />
      <span>{t("common.back")}</span>
    </button>
  );

  if (!canCreateApp) {
    return (
      <div class="stack screen-in">
        <div>{voltar}</div>
        <div class="notice notice-warn">{t("newProject.noPermission")}</div>
      </div>
    );
  }

  return (
    <div class="stack screen-in">
      <div>{voltar}</div>
      <div class="page-header">
        <div>
          <h1 class="page-title heading">{t("apps.createTitle")}</h1>
          <p class="page-subtitle">{t("newProject.manualSubtitle")}</p>
        </div>
      </div>

      <div class="card">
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
            <button type="button" class="btn" onClick={() => onNavigate("/new")}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary" disabled={submitting}>
              {submitting ? t("common.creating") : t("common.create")}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
