import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { BackupRun, BackupSchedule, BackupTarget } from "../types";

function formatBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function BackupsPage(): JSX.Element {
  const { t } = useI18n();
  const [tab, setTab] = useState<"targets" | "schedules" | "runs">("targets");
  const [targets, setTargets] = useState<BackupTarget[]>([]);
  const [schedules, setSchedules] = useState<BackupSchedule[]>([]);
  const [runs, setRuns] = useState<BackupRun[]>([]);

  // Target form
  const [tName, setTName] = useState("");
  const [tKind, setTKind] = useState<"s3" | "r2" | "local">("r2");
  const [tEndpoint, setTEndpoint] = useState("");
  const [tRegion, setTRegion] = useState("auto");
  const [tBucket, setTBucket] = useState("");
  const [tAccessKey, setTAccessKey] = useState("");
  const [tSecretKey, setTSecretKey] = useState("");
  const [tPrefix, setTPrefix] = useState("cais/");

  // Schedule form
  const [sName, setSName] = useState("");
  const [sTargetId, setSTargetId] = useState("");
  const [sSourceKind, setSSourceKind] = useState<"database" | "volume" | "cais_db">("cais_db");
  const [sSourceId, setSSourceId] = useState("");
  const [sCron, setSCron] = useState("0 3 * * *");
  const [sRetainCount, setSRetainCount] = useState("7");
  const [sRetainDays, setSRetainDays] = useState("30");

  const load = useCallback(async () => {
    const [tRes, sRes, rRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/backups/targets"),
      apiFetch<unknown>("/api/backups/schedules"),
      apiFetch<unknown>("/api/backups/runs"),
    ]);
    if (tRes.status === "fulfilled") {
      const list = extractArray<BackupTarget>(tRes.value, ["targets"]);
      setTargets(list);
      if (list.length > 0 && !sTargetId) setSTargetId(String(list[0].id));
    }
    if (sRes.status === "fulfilled") setSchedules(extractArray<BackupSchedule>(sRes.value, ["schedules"]));
    if (rRes.status === "fulfilled") setRuns(extractArray<BackupRun>(rRes.value, ["runs"]));
  }, [sTargetId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAddTarget = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/backups/targets", {
        name: tName.trim(),
        kind: tKind,
        endpoint: tEndpoint.trim() || null,
        region: tRegion.trim() || "auto",
        bucket: tBucket.trim() || "",
        access_key: tAccessKey.trim() || "",
        secret_key: tSecretKey.trim() || "",
        prefix: tPrefix.trim() || "",
      });
      pushToast("success", t("common.created"));
      setTName("");
      setTBucket("");
      setTAccessKey("");
      setTSecretKey("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteTarget = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/backups/targets/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleTestTarget = async (id: number) => {
    try {
      await apiJson("POST", `/api/backups/targets/${id}/test`);
      pushToast("success", t("backups.testOk"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddSchedule = async (e: Event) => {
    e.preventDefault();
    if (!sTargetId) return;
    try {
      await apiJson("POST", "/api/backups/schedules", {
        name: sName.trim(),
        target_id: Number(sTargetId),
        source_kind: sSourceKind,
        source_id: sSourceKind === "cais_db" || !sSourceId.trim() ? null : Number(sSourceId),
        cron_expr: sCron.trim(),
        retain_count: Number(sRetainCount) || 7,
        retain_days: Number(sRetainDays) || 30,
        enabled: true,
      });
      pushToast("success", t("common.created"));
      setSName("");
      setSSourceId("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteSchedule = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/backups/schedules/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleRunNow = async (id: number) => {
    try {
      await apiJson("POST", `/api/backups/schedules/${id}/run`);
      pushToast("success", t("backups.runStarted"));
      setTab("runs");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleRestoreRun = async (id: number) => {
    if (!window.confirm(t("backups.restoreConfirm", { id }))) return;
    try {
      await apiJson("POST", `/api/backups/runs/${id}/restore`);
      pushToast("success", t("backups.restoreStarted", { id }));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("backups.title")}</h1>
          <p class="page-subtitle">{t("backups.subtitle")}</p>
        </div>
        <button type="button" class="btn btn-sm" onClick={() => void load()}>
          <Icon name="refresh" size={14} />
          <span>{t("common.refresh")}</span>
        </button>
      </div>

      <div class="tabs">
        <button
          type="button"
          class={`tab-btn${tab === "targets" ? " active" : ""}`}
          onClick={() => setTab("targets")}
        >
          {t("backups.tabTargets")} ({targets.length})
        </button>
        <button
          type="button"
          class={`tab-btn${tab === "schedules" ? " active" : ""}`}
          onClick={() => setTab("schedules")}
        >
          {t("backups.tabSchedules")} ({schedules.length})
        </button>
        <button
          type="button"
          class={`tab-btn${tab === "runs" ? " active" : ""}`}
          onClick={() => setTab("runs")}
        >
          {t("backups.tabRuns")} ({runs.length})
        </button>
      </div>

      {tab === "targets" && (
        <div class="stack">
          <div class="card stack">
            <h3 class="card-title">{t("backups.addTarget")}</h3>
            <form class="stack" onSubmit={handleAddTarget}>
              <div class="grid-3">
                <div class="field">
                  <label class="field-label">{t("common.name")}</label>
                  <input
                    class="input"
                    required
                    value={tName}
                    onInput={(e) => setTName((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.targetKind")}</label>
                  <select
                    class="select"
                    value={tKind}
                    onChange={(e) => setTKind((e.target as HTMLSelectElement).value as "s3" | "r2" | "local")}
                  >
                    <option value="r2">{t("backups.providerR2")}</option>
                    <option value="s3">{t("backups.providerS3")}</option>
                    <option value="local">{t("backups.providerLocal")}</option>
                  </select>
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.bucket")}</label>
                  <input
                    class="input mono"
                    required={tKind !== "local"}
                    value={tBucket}
                    onInput={(e) => setTBucket((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              {tKind !== "local" && (
                <>
                  <div class="grid-3">
                    <div class="field">
                      <label class="field-label">{t("backups.endpoint")}</label>
                      <input
                        class="input mono"
                        placeholder="https://....r2.cloudflarestorage.com"
                        value={tEndpoint}
                        onInput={(e) => setTEndpoint((e.target as HTMLInputElement).value)}
                      />
                    </div>
                    <div class="field">
                      <label class="field-label">{t("backups.region")}</label>
                      <input
                        class="input mono"
                        value={tRegion}
                        onInput={(e) => setTRegion((e.target as HTMLInputElement).value)}
                      />
                    </div>
                    <div class="field">
                      <label class="field-label">{t("backups.prefix")}</label>
                      <input
                        class="input mono"
                        value={tPrefix}
                        onInput={(e) => setTPrefix((e.target as HTMLInputElement).value)}
                      />
                    </div>
                  </div>
                  <div class="grid-2">
                    <div class="field">
                      <label class="field-label">{t("backups.accessKey")}</label>
                      <input
                        class="input mono"
                        required
                        value={tAccessKey}
                        onInput={(e) => setTAccessKey((e.target as HTMLInputElement).value)}
                      />
                    </div>
                    <div class="field">
                      <label class="field-label">{t("backups.secretKey")}</label>
                      <input
                        class="input mono"
                        type="password"
                        required
                        value={tSecretKey}
                        onInput={(e) => setTSecretKey((e.target as HTMLInputElement).value)}
                      />
                    </div>
                  </div>
                </>
              )}
              <div class="row" style={{ justifyContent: "flex-end" }}>
                <button type="submit" class="btn btn-primary btn-sm">
                  <Icon name="plus" size={14} />
                  <span>{t("backups.addTarget")}</span>
                </button>
              </div>
            </form>
          </div>

          <div class="card">
            {targets.length === 0 ? (
              <p class="muted" style={{ margin: 0 }}>
                {t("backups.noTargets")}
              </p>
            ) : (
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>{t("common.name")}</th>
                      <th>{t("backups.targetKind")}</th>
                      <th>{t("backups.bucket")}</th>
                      <th>{t("common.actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {targets.map((tgt) => (
                      <tr key={tgt.id}>
                        <td style={{ fontWeight: 650 }}>{tgt.name}</td>
                        <td>
                          <span class="badge mono">{tgt.kind}</span>
                        </td>
                        <td class="mono">{tgt.bucket || tgt.prefix || "-"}</td>
                        <td>
                          <div class="row" style={{ gap: "6px" }}>
                            <button
                              type="button"
                              class="btn btn-sm"
                              onClick={() => void handleTestTarget(tgt.id)}
                            >
                              {t("common.test")}
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-icon btn-sm"
                              aria-label={t("common.delete")}
                              onClick={() => void handleDeleteTarget(tgt.id)}
                            >
                              <Icon name="trash" size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "schedules" && (
        <div class="stack">
          <div class="card stack">
            <h3 class="card-title">{t("backups.addSchedule")}</h3>
            <form class="stack" onSubmit={handleAddSchedule}>
              <div class="grid-3">
                <div class="field">
                  <label class="field-label">{t("common.name")}</label>
                  <input
                    class="input"
                    required
                    value={sName}
                    onInput={(e) => setSName((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.target")}</label>
                  <select
                    class="select"
                    required
                    value={sTargetId}
                    onChange={(e) => setSTargetId((e.target as HTMLSelectElement).value)}
                  >
                    {targets.map((tgt) => (
                      <option key={tgt.id} value={String(tgt.id)}>
                        {tgt.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.sourceKind")}</label>
                  <select
                    class="select"
                    value={sSourceKind}
                    onChange={(e) =>
                      setSSourceKind((e.target as HTMLSelectElement).value as "database" | "volume" | "cais_db")
                    }
                  >
                    <option value="cais_db">{t("backups.sourceCaisDb")}</option>
                    <option value="database">{t("backups.sourceDatabase")}</option>
                    <option value="volume">{t("backups.sourceVolume")}</option>
                  </select>
                </div>
              </div>
              <div class="grid-4">
                {sSourceKind !== "cais_db" && (
                  <div class="field">
                    <label class="field-label">{t("backups.sourceId")}</label>
                    <input
                      class="input mono"
                      type="number"
                      required
                      value={sSourceId}
                      onInput={(e) => setSSourceId((e.target as HTMLInputElement).value)}
                    />
                  </div>
                )}
                <div class="field">
                  <label class="field-label">{t("backups.cron")}</label>
                  <input
                    class="input mono"
                    required
                    value={sCron}
                    onInput={(e) => setSCron((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.retainCount")}</label>
                  <input
                    class="input mono"
                    type="number"
                    min={1}
                    value={sRetainCount}
                    onInput={(e) => setSRetainCount((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label">{t("backups.retainDays")}</label>
                  <input
                    class="input mono"
                    type="number"
                    min={1}
                    value={sRetainDays}
                    onInput={(e) => setSRetainDays((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <div class="row" style={{ justifyContent: "flex-end" }}>
                <button type="submit" class="btn btn-primary btn-sm" disabled={targets.length === 0}>
                  <Icon name="plus" size={14} />
                  <span>{t("backups.addSchedule")}</span>
                </button>
              </div>
            </form>
          </div>

          <div class="card">
            {schedules.length === 0 ? (
              <p class="muted" style={{ margin: 0 }}>
                {t("backups.noSchedules")}
              </p>
            ) : (
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>{t("common.name")}</th>
                      <th>{t("backups.sourceKind")}</th>
                      <th>{t("backups.cron")}</th>
                      <th>{t("common.actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {schedules.map((sch) => (
                      <tr key={sch.id}>
                        <td style={{ fontWeight: 650 }}>{sch.name}</td>
                        <td class="mono">
                          {sch.source_kind}
                          {sch.source_id ? ` #${sch.source_id}` : ""}
                        </td>
                        <td class="mono">{sch.cron_expr || sch.cron}</td>
                        <td>
                          <div class="row" style={{ gap: "6px" }}>
                            <button type="button" class="btn btn-sm" onClick={() => void handleRunNow(sch.id)}>
                              <Icon name="play" size={13} />
                              <span>{t("common.runNow")}</span>
                            </button>
                            <button
                              type="button"
                              class="btn btn-ghost btn-icon btn-sm"
                              aria-label={t("common.delete")}
                              onClick={() => void handleDeleteSchedule(sch.id)}
                            >
                              <Icon name="trash" size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "runs" && (
        <div class="card">
          {runs.length === 0 ? (
            <p class="muted" style={{ margin: 0 }}>
              {t("backups.noRuns")}
            </p>
          ) : (
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>{t("common.status")}</th>
                    <th>{t("backups.objectKey")}</th>
                    <th>{t("backups.size")}</th>
                    <th>{t("common.actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => {
                    const tone =
                      run.status === "succeeded"
                        ? "ok"
                        : run.status === "running"
                          ? "accent"
                          : run.status === "failed"
                            ? "err"
                            : "neutral";
                    return (
                      <tr key={run.id}>
                        <td class="mono">#{run.id}</td>
                        <td>
                          <StatusBadge tone={tone} label={run.status} />
                          {run.error && (
                            <div class="muted" style={{ fontSize: "11.5px", marginTop: "2px" }}>
                              {run.error}
                            </div>
                          )}
                        </td>
                        <td class="mono" style={{ fontSize: "12px" }}>
                          {run.object_key || "-"}
                        </td>
                        <td class="mono">{formatBytes(run.size_bytes)}</td>
                        <td>
                          {run.status === "succeeded" && (
                            <button
                              type="button"
                              class="btn btn-sm"
                              onClick={() => void handleRestoreRun(run.id)}
                            >
                              {t("common.restore")}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
