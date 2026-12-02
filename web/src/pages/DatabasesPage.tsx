import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { AppView, DatabaseEngine, ManagedDatabase } from "../types";

export function DatabasesPage(): JSX.Element {
  const { t } = useI18n();
  const [dbs, setDbs] = useState<ManagedDatabase[]>([]);
  const [apps, setApps] = useState<AppView[]>([]);
  const [loading, setLoading] = useState(true);

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [engine, setEngine] = useState<DatabaseEngine>("postgres");
  const [pgvector, setPgvector] = useState(false);
  const [publicPort, setPublicPort] = useState(false);

  const [wireTarget, setWireTarget] = useState<ManagedDatabase | null>(null);
  const [wireAppId, setWireAppId] = useState("");

  const [restoreTarget, setRestoreTarget] = useState<ManagedDatabase | null>(null);
  const [restoreSource, setRestoreSource] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    const [dRes, aRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/databases"),
      apiFetch<unknown>("/api/apps"),
    ]);
    if (dRes.status === "fulfilled") {
      setDbs(extractArray<ManagedDatabase>(dRes.value, ["databases"]));
    }
    if (aRes.status === "fulfilled") {
      const appList = extractArray<AppView>(aRes.value, ["apps"]);
      setApps(appList);
      if (appList.length > 0 && !wireAppId) {
        setWireAppId(String(appList[0].id));
      }
    }
    setLoading(false);
  }, [wireAppId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreate = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/databases", {
        name: name.trim(),
        kind: engine,
        pgvector: engine === "postgres" ? pgvector : false,
        public_port: publicPort,
      });
      pushToast("success", t("common.created"));
      setCreateOpen(false);
      setName("");
      setPgvector(false);
      setPublicPort(false);
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleLifecycle = async (id: number, action: "start" | "stop") => {
    try {
      await apiJson("POST", `/api/databases/${id}/${action}`);
      pushToast("success", t("common.updated"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleWire = async (e: Event) => {
    e.preventDefault();
    if (!wireTarget || !wireAppId) return;
    try {
      await apiJson("POST", `/api/databases/${wireTarget.id}/wire/${wireAppId}`);
      const appObj = apps.find((a) => String(a.id) === wireAppId);
      pushToast("success", t("databases.wireSuccess", { app: appObj?.name || wireAppId }));
      setWireTarget(null);
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleRestore = async (e: Event) => {
    e.preventDefault();
    if (!restoreTarget) return;
    const raw = restoreSource.trim();
    const body = raw.startsWith("/") ? { path: raw } : { sql: raw };
    try {
      await apiJson("POST", `/api/databases/${restoreTarget.id}/restore`, body);
      pushToast("success", t("databases.restoreSuccess"));
      setRestoreTarget(null);
      setRestoreSource("");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDelete = async (db: ManagedDatabase) => {
    if (!window.confirm(t("common.confirmDelete", { name: db.name }))) return;
    try {
      await apiJson("DELETE", `/api/databases/${db.id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("databases.title")}</h1>
          <p class="page-subtitle">{t("databases.subtitle")}</p>
        </div>
        <div class="header-actions">
          <button type="button" class="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
            <Icon name="plus" size={14} />
            <span>{t("databases.newDb")}</span>
          </button>
        </div>
      </div>

      {dbs.length === 0 ? (
        <div class="empty-state">
          <Icon name="database" size={28} />
          <h3>{loading ? t("common.loading") : t("databases.emptyTitle")}</h3>
          {!loading && <p>{t("databases.emptyDesc")}</p>}
          {!loading && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
              <Icon name="plus" size={14} />
              <span>{t("databases.newDb")}</span>
            </button>
          )}
        </div>
      ) : (
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("databases.engine")}</th>
                <th>{t("common.status")}</th>
                <th>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {dbs.map((db) => {
                const running = db.status === "running" || db.status === "active";
                return (
                  <tr key={db.id}>
                    <td>
                      <div style={{ fontWeight: 700 }}>{db.name}</div>
                      <div class="muted mono" style={{ fontSize: "12px" }}>
                        {db.public_port
                          ? t("databases.accessPublic", { port: db.public_port })
                          : t("databases.accessPrivate")}
                        {db.internal_host && db.internal_port ? ` · ${db.internal_host}:${db.internal_port}` : ""}
                      </div>
                    </td>
                    <td>
                      <span class="badge mono">{db.kind}</span>
                      {db.pgvector && (
                        <span class="badge badge-accent mono" style={{ marginLeft: "6px" }}>
                          pgvector
                        </span>
                      )}
                    </td>
                    <td>
                      <StatusBadge
                        tone={running ? "ok" : "warn"}
                        label={running ? t("apps.statusRunning") : t("apps.statusStopped")}
                      />
                    </td>
                    <td>
                      <div class="row" style={{ gap: "6px" }}>
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => setWireTarget(db)}
                          disabled={apps.length === 0}
                        >
                          <Icon name="plug" size={13} />
                          <span>{t("databases.wireBtn")}</span>
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => void handleLifecycle(db.id, running ? "stop" : "start")}
                        >
                          <Icon name={running ? "stop" : "play"} size={13} />
                          <span>{running ? t("apps.stop") : t("apps.start")}</span>
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => setRestoreTarget(db)}
                        >
                          {t("databases.restoreBtn")}
                        </button>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDelete(db)}
                        >
                          <Icon name="trash" size={14} />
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

      <Modal open={createOpen} title={t("databases.newDb")} onClose={() => setCreateOpen(false)}>
        <form class="stack" onSubmit={handleCreate}>
          <div class="field">
            <label class="field-label">{t("common.name")}</label>
            <input
              class="input mono"
              required
              placeholder="main-pg"
              value={name}
              onInput={(e) => setName((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="field">
            <label class="field-label">{t("databases.engine")}</label>
            <select
              class="select"
              value={engine}
              onChange={(e) => setEngine((e.target as HTMLSelectElement).value as DatabaseEngine)}
            >
              <option value="postgres">PostgreSQL</option>
              <option value="redis">Redis</option>
              <option value="mysql">MySQL</option>
              <option value="mariadb">MariaDB</option>
              <option value="mongodb">MongoDB</option>
            </select>
          </div>
          {engine === "postgres" && (
            <label class="checkbox-row">
              <input
                type="checkbox"
                checked={pgvector}
                onChange={(e) => setPgvector((e.target as HTMLInputElement).checked)}
              />
              <span>{t("databases.pgvector")}</span>
            </label>
          )}
          <label class="checkbox-row">
            <input
              type="checkbox"
              checked={publicPort}
              onChange={(e) => setPublicPort((e.target as HTMLInputElement).checked)}
            />
            <span>{t("databases.publicPort")}</span>
          </label>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setCreateOpen(false)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary">
              {t("common.create")}
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(wireTarget)}
        title={t("databases.wireTitle", { db: wireTarget?.name || "" })}
        onClose={() => setWireTarget(null)}
      >
        <form class="stack" onSubmit={handleWire}>
          <div class="notice">{t("databases.wireExplain")}</div>
          <div class="field">
            <label class="field-label">{t("databases.wireSelectApp")}</label>
            <select
              class="select"
              value={wireAppId}
              onChange={(e) => setWireAppId((e.target as HTMLSelectElement).value)}
            >
              {apps.map((a) => (
                <option key={a.id} value={String(a.id)}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setWireTarget(null)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary">
              {t("databases.wireConfirm")}
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(restoreTarget)}
        title={t("databases.restoreTitle", { db: restoreTarget?.name || "" })}
        onClose={() => setRestoreTarget(null)}
      >
        <form class="stack" onSubmit={handleRestore}>
          <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
            {t("databases.restoreHint")}
          </p>
          <div class="field">
            <label class="field-label">{t("databases.restoreSource")}</label>
            <textarea
              class="textarea mono"
              required
              value={restoreSource}
              onInput={(e) => setRestoreSource((e.target as HTMLTextAreaElement).value)}
            />
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setRestoreTarget(null)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary">
              {t("common.restore")}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
