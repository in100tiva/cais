import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { ActionMenu, SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, DatabaseEngine, ManagedDatabase, UserInfo } from "../types";

export function DatabasesPage({ user }: { user: UserInfo | null }): JSX.Element {
  const { t } = useI18n();
  const canCreate = hasPerm(user, "databases", "create");
  const canUpdate = hasPerm(user, "databases", "update");
  const canDelete = hasPerm(user, "databases", "delete");
  const canRestore = canDelete;
  const readOnly = isReadOnlyRole(user);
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

  const engineOptions: SelectOption[] = [
    { value: "postgres", label: "PostgreSQL", hint: "pgvector" },
    { value: "redis", label: "Redis" },
    { value: "mysql", label: "MySQL" },
    { value: "mariadb", label: "MariaDB" },
    { value: "mongodb", label: "MongoDB" },
  ];

  const appOptions: SelectOption[] = apps.map((a) => ({
    value: String(a.id),
    label: a.name,
    hint: a.domain || a.source,
  }));

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <div class="kicker">POSTGRES · REDIS · MYSQL · MONGO</div>
          <h1 class="page-title serif-title">{t("databases.title")}</h1>
          <p class="page-subtitle">{t("databases.subtitle")}</p>
        </div>
        <div class="header-actions">
          {readOnly && (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          )}
          {canCreate && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
              <Icon name="plus" size={14} />
              <span>{t("databases.newDb")}</span>
            </button>
          )}
        </div>
      </div>

      {dbs.length === 0 ? (
        <div class="empty-state">
          <Icon name="database" size={28} />
          <h3>{loading ? t("common.loading") : t("databases.emptyTitle")}</h3>
          {!loading && <p>{t("databases.emptyDesc")}</p>}
          {!loading && canCreate && (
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
                      <div class="muted mono tabular-nums" style={{ fontSize: "12px" }}>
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
                        {canUpdate && (
                          <>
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
                          </>
                        )}
                        {(canRestore || canDelete) && (
                          <ActionMenu
                            ariaLabel={t("common.actions")}
                            align="end"
                            width={220}
                            triggerClassName="btn btn-ghost btn-icon btn-sm"
                            lines={[
                              ...(canRestore
                                ? [
                                    {
                                      id: "restore",
                                      label: t("databases.restoreBtn"),
                                      icon: <Icon name="backup" size={14} />,
                                      opensModal: true,
                                      onSelect: () => setRestoreTarget(db),
                                    },
                                  ]
                                : []),
                              ...(canRestore && canDelete
                                ? [{ kind: "separator" as const, id: "sep" }]
                                : []),
                              ...(canDelete
                                ? [
                                    {
                                      id: "delete",
                                      label: t("common.delete"),
                                      icon: <Icon name="trash" size={14} />,
                                      tone: "danger" as const,
                                      onSelect: () => void handleDelete(db),
                                    },
                                  ]
                                : []),
                            ]}
                          >
                            {() => <Icon name="moreVertical" size={15} />}
                          </ActionMenu>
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
            <SelectMenu
              value={engine}
              options={engineOptions}
              onChange={(v) => setEngine(v as DatabaseEngine)}
              ariaLabel={t("databases.engine")}
            />
          </div>
          {engine === "postgres" && (
            <Toggle
              checked={pgvector}
              onChange={setPgvector}
              label={t("databases.pgvector")}
            />
          )}
          <Toggle
            checked={publicPort}
            onChange={setPublicPort}
            label={t("databases.publicPort")}
          />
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
            <SelectMenu
              value={wireAppId || null}
              options={appOptions}
              onChange={setWireAppId}
              searchable={appOptions.length >= 8}
              ariaLabel={t("databases.wireSelectApp")}
            />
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
