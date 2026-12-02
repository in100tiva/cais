import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { SelectMenu, type SelectOption } from "../dropdown";
import { Icon } from "../Icon";
import { pushToast } from "../Toast";
import { useI18n } from "../../i18n";
import type { AppView, SecretProviderItem, SharedEnv } from "../../types";

type EnvCategory = "runtime" | "build_env" | "build_secrets";

function parseDotEnv(raw: string): { pairs: Record<string, string>; badLine: string | null } {
  const pairs: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const noExport = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eq = noExport.indexOf("=");
    if (eq <= 0) return { pairs: {}, badLine: trimmed };
    const key = noExport.slice(0, eq).trim();
    let val = noExport.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) return { pairs: {}, badLine: trimmed };
    pairs[key] = val;
  }
  return { pairs, badLine: null };
}

export function TabEnv({
  app,
  onUpdated,
  canEdit = true,
  canManageShared = true,
  canFetchSecrets = true,
}: {
  app: AppView;
  onUpdated: (app: AppView) => void;
  canEdit?: boolean;
  canManageShared?: boolean;
  canFetchSecrets?: boolean;
}): JSX.Element {
  const { t } = useI18n();
  const [cat, setCat] = useState<EnvCategory>("runtime");
  const [newKey, setNewKey] = useState("");
  const [newVal, setNewVal] = useState("");
  const [bulkText, setBulkText] = useState("");
  const [saving, setSaving] = useState(false);

  const [sharedEnvs, setSharedEnvs] = useState<SharedEnv[]>([]);
  const [sharedKey, setSharedKey] = useState("");
  const [sharedVal, setSharedVal] = useState("");
  const [sharedScope, setSharedScope] = useState("global");

  // External Secret Provider / Zero-Exposure
  const [providers, setProviders] = useState<SecretProviderItem[]>([]);
  const [secretMode, setSecretMode] = useState<string>(app.secret_mode || "native");
  const [secretProviderId, setSecretProviderId] = useState<string>(
    app.secret_provider_id != null ? String(app.secret_provider_id) : "",
  );
  const [secretNamespace, setSecretNamespace] = useState<string>(app.secret_namespace || "");
  const [offlinePolicy, setOfflinePolicy] = useState<string>(app.secret_offline_policy || "cache");
  const [syncing, setSyncing] = useState(false);

  const loadShared = useCallback(async () => {
    if (!canFetchSecrets) return;
    const [sRes, pRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/shared-envs"),
      apiFetch<unknown>("/api/secrets/providers"),
    ]);
    if (sRes.status === "fulfilled") setSharedEnvs(extractArray<SharedEnv>(sRes.value, ["shared_envs"]));
    if (pRes.status === "fulfilled") setProviders(extractArray<SecretProviderItem>(pRes.value, ["providers"]));
  }, [canFetchSecrets]);

  useEffect(() => {
    void loadShared();
  }, [loadShared]);

  useEffect(() => {
    setSecretMode(app.secret_mode || "native");
    setSecretProviderId(app.secret_provider_id != null ? String(app.secret_provider_id) : "");
    setSecretNamespace(app.secret_namespace || "");
    setOfflinePolicy(app.secret_offline_policy || "cache");
  }, [app.secret_mode, app.secret_provider_id, app.secret_namespace, app.secret_offline_policy]);

  const currentKeys =
    cat === "runtime"
      ? app.env_keys
      : cat === "build_env"
        ? app.build_env_keys
        : app.build_secret_keys;

  const applyVars = async (pairs: Record<string, string>) => {
    setSaving(true);
    try {
      let updated: AppView;
      if (cat === "runtime") {
        updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}/env`, { set: pairs });
      } else {
        updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}`, { [cat]: pairs });
      }
      pushToast("success", t("common.saved"));
      onUpdated(updated);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleAddSingle = async (e: Event) => {
    e.preventDefault();
    if (!newKey.trim()) return;
    await applyVars({ [newKey.trim()]: newVal });
    setNewKey("");
    setNewVal("");
  };

  const handleBulkApply = async () => {
    const { pairs, badLine } = parseDotEnv(bulkText);
    if (badLine) {
      pushToast("error", t("appEnv.bulkInvalid", { line: badLine }));
      return;
    }
    if (Object.keys(pairs).length === 0) {
      pushToast("error", t("appEnv.bulkEmpty"));
      return;
    }
    await applyVars(pairs);
    setBulkText("");
  };

  const handleUnset = async (key: string) => {
    if (cat !== "runtime" && currentKeys.length > 1 && !window.confirm(t("common.confirmDelete", { name: key }))) {
      return;
    }
    setSaving(true);
    try {
      let updated: AppView;
      if (cat === "runtime") {
        updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}/env`, { unset: [key] });
      } else {
        // PatchField replace clear when removing all or setting empty
        updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}`, { [cat]: {} });
      }
      pushToast("success", t("common.deleted"));
      onUpdated(updated);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleCreateShared = async (e: Event) => {
    e.preventDefault();
    if (!sharedKey.trim()) return;
    try {
      const normalizedScope =
        sharedScope === "project"
          ? "project:1"
          : sharedScope === "environment"
            ? app.environment_id
              ? `env:${app.environment_id}`
              : "env:1"
            : sharedScope;
      await apiJson("POST", "/api/shared-envs", {
        key: sharedKey.trim(),
        value: sharedVal,
        scope: normalizedScope,
        is_secret: true,
      });
      pushToast("success", t("common.created"));
      setSharedKey("");
      setSharedVal("");
      void loadShared();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteShared = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/shared-envs/${id}`);
      pushToast("success", t("common.deleted"));
      void loadShared();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleSaveSecretBinding = async (e: Event) => {
    e.preventDefault();
    setSaving(true);
    try {
      const updated = await apiJson<AppView>("PATCH", `/api/apps/${app.id}`, {
        secret_mode: secretMode,
        secret_provider_id: secretProviderId ? Number(secretProviderId) : null,
        secret_namespace: secretNamespace.trim() || null,
        secret_offline_policy: offlinePolicy,
      });
      pushToast("success", t("common.saved"));
      onUpdated(updated);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleSyncSecrets = async () => {
    setSyncing(true);
    try {
      await apiJson("POST", `/api/apps/${app.id}/secrets/sync`, {});
      pushToast("success", t("appEnv.syncDone"));
      const refreshed = await apiFetch<AppView>(`/api/apps/${app.id}`);
      onUpdated(refreshed);
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSyncing(false);
    }
  };

  const secretModeOptions: SelectOption[] = [
    { value: "native", label: t("appEnv.modeNative") },
    { value: "pull", label: t("appEnv.modePull") },
    { value: "zero_exposure", label: t("appEnv.modeZeroExposure") },
  ];

  const providerOptions: SelectOption[] = [
    { value: "", label: t("appEnv.noProvider") },
    ...providers.map((p) => ({ value: String(p.id), label: `${p.name} (${p.kind})` })),
  ];

  const offlinePolicyOptions: SelectOption[] = [
    { value: "cache", label: t("appEnv.policyCache") },
    { value: "fail_closed", label: t("appEnv.policyFail") },
  ];

  const sharedScopeOptions: SelectOption[] = [
    { value: "global", label: t("appEnv.scopeGlobal") },
    { value: "project", label: t("appEnv.scopeProject") },
    { value: "environment", label: t("appEnv.scopeEnv") },
  ];

  return (
    <div class="stack tab-panel">
      <div class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">01 · SECRETS · ZERO-EXPOSURE</div>
            <h3 class="card-title" style={{ margin: 0 }}>
              {t("appEnv.secretProviderTitle")}
            </h3>
          </div>
          {canEdit && secretMode !== "native" && (
            <button
              type="button"
              class="btn btn-sm"
              disabled={syncing || !secretProviderId}
              onClick={() => void handleSyncSecrets()}
            >
              <Icon name="refresh" size={13} />
              <span>{t("appEnv.syncNowBtn")}</span>
            </button>
          )}
        </div>

        <form class="stack" onSubmit={handleSaveSecretBinding}>
          <div class="grid-4">
            <div class="field">
              <label class="field-label">{t("appEnv.secretModeLabel")}</label>
              <SelectMenu
                value={secretMode}
                options={secretModeOptions}
                onChange={setSecretMode}
                disabled={!canEdit}
                ariaLabel={t("appEnv.secretModeLabel")}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appEnv.providerSelectLabel")}</label>
              <SelectMenu
                value={secretProviderId}
                options={providerOptions}
                onChange={setSecretProviderId}
                disabled={!canEdit || secretMode === "native"}
                searchable={providerOptions.length >= 8}
                ariaLabel={t("appEnv.providerSelectLabel")}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appEnv.namespaceLabel")}</label>
              <input
                class="input mono"
                disabled={!canEdit || secretMode === "native"}
                placeholder={t("appEnv.namespacePlaceholder")}
                value={secretNamespace}
                onInput={(e) => setSecretNamespace((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appEnv.offlinePolicyLabel")}</label>
              <SelectMenu
                value={offlinePolicy}
                options={offlinePolicyOptions}
                onChange={setOfflinePolicy}
                disabled={!canEdit || secretMode === "native"}
                ariaLabel={t("appEnv.offlinePolicyLabel")}
              />
            </div>
          </div>

          {secretMode === "zero_exposure" && (
            <div class="notice notice-ok" style={{ fontSize: "12.5px" }}>
              {t("appEnv.zeroExposureHint")}
            </div>
          )}

          {canEdit && (
            <div class="row" style={{ justifyContent: "flex-end" }}>
              <button type="submit" class="btn btn-primary btn-sm" disabled={saving}>
                {t("appEnv.saveBindingBtn")}
              </button>
            </div>
          )}
        </form>
      </div>

      <div class="notice notice-warn row">
        <Icon name="lock" size={16} />
        <span>{t("appEnv.securityNotice")}</span>
      </div>

      <div class="tabs" style={{ marginBottom: "4px" }}>
        <button
          type="button"
          class={`tab-btn${cat === "runtime" ? " active" : ""}`}
          onClick={() => setCat("runtime")}
        >
          <span>{t("appEnv.runtimeTab")}</span>
          <span class="mono tabular-nums">({app.env_keys.length})</span>
        </button>
        <button
          type="button"
          class={`tab-btn${cat === "build_env" ? " active" : ""}`}
          onClick={() => setCat("build_env")}
        >
          <span>{t("appEnv.buildPublicTab")}</span>
          <span class="mono tabular-nums">({app.build_env_keys.length})</span>
        </button>
        <button
          type="button"
          class={`tab-btn${cat === "build_secrets" ? " active" : ""}`}
          onClick={() => setCat("build_secrets")}
        >
          <span>{t("appEnv.buildSecretTab")}</span>
          <span class="mono tabular-nums">({app.build_secret_keys.length})</span>
        </button>
      </div>

      <div class="grid-2 tab-panel" key={cat}>
        <div class="card stack">
          <div>
            <div class="kicker">02 · .ENV</div>
            <h3 class="card-title" style={{ marginBottom: 0 }}>
              {t("appEnv.currentKeys", { count: currentKeys.length })}
            </h3>
          </div>
          {canEdit && (
          <form class="row" onSubmit={handleAddSingle}>
            <input
              class="input mono"
              style={{ flex: "1 1 130px" }}
              required
              placeholder={t("appEnv.keyPlaceholder")}
              value={newKey}
              onInput={(e) => setNewKey((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono"
              style={{ flex: "1.4 1 150px" }}
              type="password"
              placeholder={t("appEnv.valuePlaceholder")}
              value={newVal}
              onInput={(e) => setNewVal((e.target as HTMLInputElement).value)}
            />
            <button type="submit" class="btn btn-primary btn-sm" disabled={saving}>
              {t("appEnv.addVar")}
            </button>
          </form>
          )}

          {currentKeys.length === 0 ? (
            <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
              {t("appEnv.noKeys")}
            </p>
          ) : (
            <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
              <table class="table">
                <tbody>
                  {currentKeys.map((k) => (
                    <tr key={k}>
                      <td class="mono" style={{ fontWeight: 600 }}>
                        {k}
                      </td>
                      <td class="muted mono" style={{ fontSize: "12px" }}>
                        {t("appEnv.valueHidden")}
                      </td>
                      <td style={{ textAlign: "right" }}>
                        {canEdit && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            disabled={saving}
                            aria-label={t("common.delete")}
                            onClick={() => void handleUnset(k)}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {canEdit && (
        <div class="card stack">
          <div>
            <div class="kicker">BULK · DOTENV</div>
            <h3 class="card-title" style={{ marginBottom: 0 }}>
              {t("appEnv.bulkTitle")}
            </h3>
          </div>
          <textarea
            class="textarea mono"
            style={{ minHeight: "170px" }}
            placeholder={t("appEnv.bulkPlaceholder")}
            value={bulkText}
            onInput={(e) => setBulkText((e.target as HTMLTextAreaElement).value)}
          />
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={saving || !bulkText.trim()}
              onClick={() => void handleBulkApply()}
            >
              {t("appEnv.bulkApply")}
            </button>
          </div>
        </div>
        )}
      </div>

      <div class="card stack">
        <div>
          <div class="kicker">03 · SHARED ENVS</div>
          <h3 class="card-title" style={{ marginBottom: 0 }}>
            {t("appEnv.sharedTitle")}
          </h3>
        </div>
        {canManageShared && (
        <form class="row" onSubmit={handleCreateShared}>
          <input
            class="input mono"
            style={{ flex: "1 1 160px" }}
            required
            placeholder={t("appEnv.keyPlaceholder")}
            value={sharedKey}
            onInput={(e) => setSharedKey((e.target as HTMLInputElement).value)}
          />
          <input
            class="input mono"
            style={{ flex: "1.4 1 180px" }}
            type="password"
            required
            placeholder={t("appEnv.valuePlaceholder")}
            value={sharedVal}
            onInput={(e) => setSharedVal((e.target as HTMLInputElement).value)}
          />
          <div style={{ flex: "0 1 170px", minWidth: "150px" }}>
            <SelectMenu
              value={sharedScope}
              options={sharedScopeOptions}
              onChange={setSharedScope}
              ariaLabel={t("appEnv.sharedScope")}
            />
          </div>
          <button type="submit" class="btn btn-sm">
            <Icon name="plus" size={14} />
            <span>{t("appEnv.addShared")}</span>
          </button>
        </form>
        )}

        {sharedEnvs.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appEnv.noShared")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {sharedEnvs.map((item) => (
                  <tr key={item.id}>
                    <td class="mono" style={{ fontWeight: 600 }}>
                      {item.key}
                    </td>
                    <td>
                      <span class="badge">{item.scope || "global"}</span>
                    </td>
                    <td class="muted mono" style={{ fontSize: "12px" }}>
                      {t("appEnv.valueHidden")}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canManageShared && (
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteShared(item.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
