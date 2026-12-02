import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { pushToast } from "../Toast";
import { useI18n } from "../../i18n";
import type { AppView, BuildPack, Registry } from "../../types";

interface TabGeneralProps {
  app: AppView;
  onUpdated: (app: AppView) => void;
}

function watchPathsToText(wp?: string[] | string | null): string {
  if (!wp) return "";
  return Array.isArray(wp) ? wp.join(", ") : wp;
}

export function TabGeneral({ app, onUpdated }: TabGeneralProps): JSX.Element {
  const { t } = useI18n();
  const [registries, setRegistries] = useState<Registry[]>([]);
  const [saving, setSaving] = useState(false);

  const [sourceKind, setSourceKind] = useState<string>(app.source_kind);
  const [source, setSource] = useState<string>(app.source);
  const [gitRef, setGitRef] = useState<string>(app.git_ref || "");
  const [gitToken, setGitToken] = useState<string>("");
  const [clearToken, setClearToken] = useState(false);
  const [autoDeploy, setAutoDeploy] = useState<boolean>(app.auto_deploy);

  const [buildPack, setBuildPack] = useState<string>(app.build_pack || "auto");
  const [baseDir, setBaseDir] = useState<string>(app.base_directory || "");
  const [publishDir, setPublishDir] = useState<string>(app.publish_directory || "");
  const [watchPaths, setWatchPaths] = useState<string>(watchPathsToText(app.watch_paths));
  const [preDeploy, setPreDeploy] = useState<string>(app.pre_deploy_cmd || "");
  const [postDeploy, setPostDeploy] = useState<string>(app.post_deploy_cmd || "");
  const [disableCache, setDisableCache] = useState<boolean>(Boolean(app.disable_build_cache));
  const [imagesToKeep, setImagesToKeep] = useState<string>(
    app.images_to_keep != null ? String(app.images_to_keep) : "5",
  );
  const [registryId, setRegistryId] = useState<string>(
    app.registry_id != null ? String(app.registry_id) : "",
  );
  const [composeYaml, setComposeYaml] = useState<string>(app.compose_yaml || "");

  const [port, setPort] = useState<string>(app.port != null ? String(app.port) : "");
  const [hostPort, setHostPort] = useState<string>(app.host_port != null ? String(app.host_port) : "");

  const [healthPath, setHealthPath] = useState<string>(app.health_path || "/");
  const [healthTimeout, setHealthTimeout] = useState<string>(String(app.health_timeout_secs ?? 60));
  const [healthStatusMax, setHealthStatusMax] = useState<string>(String(app.health_status_max ?? 399));
  const [drainSecs, setDrainSecs] = useState<string>(String(app.drain_secs ?? 5));

  const [memoryMb, setMemoryMb] = useState<string>(app.memory_mb != null ? String(app.memory_mb) : "");
  const [cpus, setCpus] = useState<string>(app.cpus != null ? String(app.cpus) : "");
  const [pidsLimit, setPidsLimit] = useState<string>(String(app.pids_limit ?? 256));

  useEffect(() => {
    apiFetch<unknown>("/api/registries")
      .then((res) => setRegistries(extractArray<Registry>(res, ["registries"])))
      .catch(() => {});
  }, []);

  useEffect(() => {
    setSourceKind(app.source_kind);
    setSource(app.source);
    setGitRef(app.git_ref || "");
    setGitToken("");
    setClearToken(false);
    setAutoDeploy(app.auto_deploy);
    setBuildPack(app.build_pack || "auto");
    setBaseDir(app.base_directory || "");
    setPublishDir(app.publish_directory || "");
    setWatchPaths(watchPathsToText(app.watch_paths));
    setPreDeploy(app.pre_deploy_cmd || "");
    setPostDeploy(app.post_deploy_cmd || "");
    setDisableCache(Boolean(app.disable_build_cache));
    setImagesToKeep(app.images_to_keep != null ? String(app.images_to_keep) : "5");
    setRegistryId(app.registry_id != null ? String(app.registry_id) : "");
    setComposeYaml(app.compose_yaml || "");
    setPort(app.port != null ? String(app.port) : "");
    setHostPort(app.host_port != null ? String(app.host_port) : "");
    setHealthPath(app.health_path || "/");
    setHealthTimeout(String(app.health_timeout_secs ?? 60));
    setHealthStatusMax(String(app.health_status_max ?? 399));
    setDrainSecs(String(app.drain_secs ?? 5));
    setMemoryMb(app.memory_mb != null ? String(app.memory_mb) : "");
    setCpus(app.cpus != null ? String(app.cpus) : "");
    setPidsLimit(String(app.pids_limit ?? 256));
  }, [app]);

  const handleSave = async (e: Event) => {
    e.preventDefault();
    setSaving(true);
    try {
      const parsedWatchPaths = watchPaths
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const payload: Record<string, unknown> = {
        build_pack: buildPack as BuildPack,
        base_directory: baseDir.trim() || null,
        publish_directory: publishDir.trim() || null,
        watch_paths: parsedWatchPaths,
        pre_deploy_cmd: preDeploy.trim() || null,
        post_deploy_cmd: postDeploy.trim() || null,
        disable_build_cache: disableCache,
        images_to_keep: imagesToKeep.trim() ? Number(imagesToKeep) : null,
        registry_id: registryId ? Number(registryId) : null,
        compose_yaml: composeYaml.trim() ? composeYaml : null,
        port: port.trim() ? Number(port) : null,
        host_port: hostPort.trim() ? Number(hostPort) : null,
        health_path: healthPath.trim() || "/",
        health_timeout_secs: Number(healthTimeout) || 60,
        health_status_max: Number(healthStatusMax) || 399,
        drain_secs: Number(drainSecs) || 5,
        memory_mb: memoryMb.trim() ? Number(memoryMb) : null,
        cpus: cpus.trim() ? Number(cpus) : null,
        pids_limit: Number(pidsLimit) || 256,
      };

      if (sourceKind === "git") {
        payload.git_url = source.trim();
        payload.git_ref = gitRef.trim() || null;
        payload.auto_deploy = autoDeploy;
        if (clearToken) payload.git_token = "";
        else if (gitToken.trim()) payload.git_token = gitToken.trim();
      } else if (sourceKind === "image") {
        payload.image = source.trim();
        payload.git_ref = null;
        payload.git_token = "";
        payload.auto_deploy = false;
      } else if (sourceKind === "compose") {
        payload.build_pack = "compose";
        payload.git_ref = null;
        payload.git_token = "";
        payload.auto_deploy = false;
      }

      const updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}`, payload);
      pushToast("success", t("common.saved"));
      onUpdated(updated);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form class="stack" onSubmit={handleSave}>
      <div class="card stack">
        <h3 class="card-title">{t("appGeneral.sourceSection")}</h3>
        <div class="grid-2">
          <div class="field">
            <label class="field-label">{t("apps.sourceType")}</label>
            <select
              class="select"
              value={sourceKind}
              onChange={(e) => setSourceKind((e.target as HTMLSelectElement).value)}
            >
              <option value="git">{t("apps.sourceGit")}</option>
              <option value="image">{t("apps.sourceImage")}</option>
              <option value="compose">{t("apps.sourceCompose")}</option>
            </select>
          </div>
          {sourceKind !== "compose" && (
            <div class="field">
              <label class="field-label">{sourceKind === "git" ? t("apps.gitUrl") : t("apps.imageRef")}</label>
              <input
                class="input mono"
                required
                value={source}
                onInput={(e) => setSource((e.target as HTMLInputElement).value)}
              />
            </div>
          )}
        </div>

        {sourceKind === "git" && (
          <>
            <div class="grid-2">
              <div class="field">
                <label class="field-label">{t("apps.gitRef")}</label>
                <input
                  class="input mono"
                  placeholder="main"
                  value={gitRef}
                  onInput={(e) => setGitRef((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("apps.gitToken")}</label>
                <input
                  class="input mono"
                  type="password"
                  disabled={clearToken}
                  placeholder={app.has_git_token ? "••••••••" : ""}
                  value={gitToken}
                  onInput={(e) => setGitToken((e.target as HTMLInputElement).value)}
                />
                {app.has_git_token && <span class="field-hint">{t("apps.gitTokenSaved")}</span>}
              </div>
            </div>
            <div class="row">
              <label class="checkbox-row">
                <input
                  type="checkbox"
                  checked={autoDeploy}
                  onChange={(e) => setAutoDeploy((e.target as HTMLInputElement).checked)}
                />
                <span>{t("apps.autoDeploy")}</span>
              </label>
              {app.has_git_token && (
                <label class="checkbox-row">
                  <input
                    type="checkbox"
                    checked={clearToken}
                    onChange={(e) => setClearToken((e.target as HTMLInputElement).checked)}
                  />
                  <span>{t("appGeneral.clearToken")}</span>
                </label>
              )}
            </div>
          </>
        )}
      </div>

      <div class="card stack">
        <h3 class="card-title">{t("appGeneral.buildSection")}</h3>
        <div class="grid-3">
          <div class="field">
            <label class="field-label">{t("apps.buildPack")}</label>
            <select
              class="select"
              value={buildPack}
              onChange={(e) => setBuildPack((e.target as HTMLSelectElement).value)}
            >
              <option value="auto">{t("apps.packAuto")}</option>
              <option value="dockerfile">{t("apps.packDockerfile")}</option>
              <option value="compose">{t("apps.packCompose")}</option>
              <option value="railpack">{t("apps.packRailpack")}</option>
              <option value="static">{t("apps.packStatic")}</option>
              <option value="image">{t("apps.packImage")}</option>
            </select>
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.registry")}</label>
            <select
              class="select"
              value={registryId}
              onChange={(e) => setRegistryId((e.target as HTMLSelectElement).value)}
            >
              <option value="">{t("appGeneral.noRegistry")}</option>
              {registries.map((r) => (
                <option key={r.id} value={String(r.id)}>
                  {r.name} ({r.url})
                </option>
              ))}
            </select>
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.imagesToKeep")}</label>
            <input
              class="input mono"
              type="number"
              min={1}
              max={50}
              value={imagesToKeep}
              onInput={(e) => setImagesToKeep((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>

        <div class="grid-3">
          <div class="field">
            <label class="field-label">{t("appGeneral.baseDir")}</label>
            <input
              class="input mono"
              placeholder="."
              value={baseDir}
              onInput={(e) => setBaseDir((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.publishDir")}</label>
            <input
              class="input mono"
              placeholder="dist"
              value={publishDir}
              onInput={(e) => setPublishDir((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.watchPaths")}</label>
            <input
              class="input mono"
              placeholder="apps/api/**"
              value={watchPaths}
              onInput={(e) => setWatchPaths((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label">{t("appGeneral.preDeploy")}</label>
            <input
              class="input mono"
              value={preDeploy}
              onInput={(e) => setPreDeploy((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.postDeploy")}</label>
            <input
              class="input mono"
              value={postDeploy}
              onInput={(e) => setPostDeploy((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>

        {(buildPack === "compose" || sourceKind === "compose") && (
          <div class="field">
            <label class="field-label">{t("appGeneral.composeYaml")}</label>
            <textarea
              class="textarea mono"
              style={{ minHeight: "150px" }}
              value={composeYaml}
              onInput={(e) => setComposeYaml((e.target as HTMLTextAreaElement).value)}
            />
          </div>
        )}

        <label class="checkbox-row">
          <input
            type="checkbox"
            checked={disableCache}
            onChange={(e) => setDisableCache((e.target as HTMLInputElement).checked)}
          />
          <span>{t("appGeneral.disableCache")}</span>
        </label>
      </div>

      <div class="grid-2">
        <div class="card stack">
          <h3 class="card-title">{t("appGeneral.healthSection")}</h3>
          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("apps.port")}</label>
              <input
                class="input mono"
                type="number"
                min={1}
                max={65535}
                value={port}
                onInput={(e) => setPort((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("apps.hostPort")}</label>
              <input
                class="input mono"
                type="number"
                min={1}
                max={65535}
                value={hostPort}
                onInput={(e) => setHostPort((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appGeneral.healthPath")}</label>
              <input
                class="input mono"
                value={healthPath}
                onInput={(e) => setHealthPath((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appGeneral.healthTimeout")}</label>
              <input
                class="input mono"
                type="number"
                min={1}
                value={healthTimeout}
                onInput={(e) => setHealthTimeout((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appGeneral.healthStatusMax")}</label>
              <input
                class="input mono"
                type="number"
                min={200}
                max={599}
                value={healthStatusMax}
                onInput={(e) => setHealthStatusMax((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appGeneral.drainSecs")}</label>
              <input
                class="input mono"
                type="number"
                min={0}
                value={drainSecs}
                onInput={(e) => setDrainSecs((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>
        </div>

        <div class="card stack">
          <h3 class="card-title">{t("appGeneral.limitsSection")}</h3>
          <div class="field">
            <label class="field-label">{t("appGeneral.memoryMb")}</label>
            <input
              class="input mono"
              type="number"
              min={32}
              placeholder="512"
              value={memoryMb}
              onInput={(e) => setMemoryMb((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.cpus")}</label>
            <input
              class="input mono"
              type="number"
              step="0.1"
              min={0.1}
              placeholder="1.0"
              value={cpus}
              onInput={(e) => setCpus((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("appGeneral.pidsLimit")}</label>
            <input
              class="input mono"
              type="number"
              min={16}
              value={pidsLimit}
              onInput={(e) => setPidsLimit((e.target as HTMLInputElement).value)}
            />
          </div>
        </div>
      </div>

      <div class="row" style={{ justifyContent: "flex-end" }}>
        <button type="submit" class="btn btn-primary" disabled={saving}>
          {saving ? t("common.saving") : t("appGeneral.saveChanges")}
        </button>
      </div>
    </form>
  );
}
