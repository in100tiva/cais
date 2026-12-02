import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray, openAuthenticatedFlow } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type {
  CloudflareZone,
  ClusterNode,
  GitHubAppItem,
  IntegrationItem,
  SecretProviderItem,
  SecretProviderKind,
  UserInfo,
} from "../types";

export function IntegrationsPage({ user }: { user: UserInfo | null }): JSX.Element {
  const { t } = useI18n();
  const canReadIntegrations = hasPerm(user, "integrations", "read");
  const canEditIntegrations =
    hasPerm(user, "integrations", "create") || hasPerm(user, "integrations", "update");
  const canDeleteIntegrations = hasPerm(user, "integrations", "delete");
  const canEditSecrets = hasPerm(user, "secrets", "create") || hasPerm(user, "secrets", "update");
  const canDeleteSecrets = hasPerm(user, "secrets", "delete");
  const canReadSecrets = hasPerm(user, "secrets", "read");
  const canEditNodes = hasPerm(user, "nodes", "create") || hasPerm(user, "nodes", "update");
  const canDeleteNodes = hasPerm(user, "nodes", "delete");
  const readOnly = isReadOnlyRole(user);
  const [integrations, setIntegrations] = useState<IntegrationItem[]>([]);
  const [zones, setZones] = useState<CloudflareZone[]>([]);
  const [providers, setProviders] = useState<SecretProviderItem[]>([]);
  const [ghApps, setGhApps] = useState<GitHubAppItem[]>([]);
  const [nodes, setNodes] = useState<ClusterNode[]>([]);

  // Cloudflare state
  const [cfToken, setCfToken] = useState("");
  const [cfBusy, setCfBusy] = useState(false);
  const [cfZoneId, setCfZoneId] = useState("");
  const [r2Bucket, setR2Bucket] = useState("cais-backups");
  const [originDomains, setOriginDomains] = useState("");
  const [accessDomain, setAccessDomain] = useState("");
  const [dnsDomain, setDnsDomain] = useState("");

  // Secrets provider form
  const [provName, setProvName] = useState("");
  const [provKind, setProvKind] = useState<SecretProviderKind>("keyhybrid");
  const [provUrl, setProvUrl] = useState("");
  const [provToken, setProvToken] = useState("");
  const [provExtra, setProvExtra] = useState("");
  const [keysPreview, setKeysPreview] = useState<string | null>(null);

  // Node form
  const [nodeName, setNodeName] = useState("");
  const [nodeAddr, setNodeAddr] = useState("");
  const [nodeAgentUrl, setNodeAgentUrl] = useState("");
  const [nodeToken, setNodeToken] = useState("");
  const [nodeTsIp, setNodeTsIp] = useState("");
  const [nodeRole, setNodeRole] = useState<"deployment" | "build" | "both">("both");

  // Tailscale script generator
  const [tsAuthKey, setTsAuthKey] = useState("");
  const [tsHostname, setTsHostname] = useState("");
  const [tsTags, setTsTags] = useState("tag:cais-node");
  const [tsScript, setTsScript] = useState("");

  const loadAll = useCallback(async () => {
    if (!canReadIntegrations) return;
    const [iRes, zRes, pRes, gRes, nRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/integrations"),
      apiFetch<unknown>("/api/integrations/cloudflare/zones"),
      canReadSecrets ? apiFetch<unknown>("/api/secrets/providers") : Promise.resolve([]),
      apiFetch<unknown>("/api/integrations/github/apps"),
      hasPerm(user, "nodes", "read") ? apiFetch<unknown>("/api/nodes") : Promise.resolve([]),
    ]);
    if (iRes.status === "fulfilled") {
      setIntegrations(extractArray<IntegrationItem>(iRes.value, ["integrations"]));
    }
    if (zRes.status === "fulfilled") {
      const zList = extractArray<CloudflareZone>(zRes.value, ["zones"]);
      setZones(zList);
      if (zList.length > 0 && !cfZoneId) setCfZoneId(zList[0].zone_id);
    }
    if (pRes.status === "fulfilled") {
      setProviders(extractArray<SecretProviderItem>(pRes.value, ["providers"]));
    }
    if (gRes.status === "fulfilled") {
      setGhApps(extractArray<GitHubAppItem>(gRes.value, ["apps", "github_apps"]));
    }
    if (nRes.status === "fulfilled") {
      setNodes(extractArray<ClusterNode>(nRes.value, ["nodes"]));
    }
  }, [canReadIntegrations, canReadSecrets, cfZoneId, user]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  if (!canReadIntegrations) {
    return (
      <div class="stack screen-in">
        <div class="page-header">
          <div>
            <div class="kicker">RBAC · RESTRICTED</div>
            <h1 class="page-title serif-title">{t("integrations.title")}</h1>
          </div>
          {readOnly && (
            <div class="header-actions">
              <span class="badge badge-readonly">
                <Icon name="eye" size={12} />
                <span>{t("rbac.readOnlyInternPill")}</span>
              </span>
            </div>
          )}
        </div>
        <div class="card">
          <div class="notice notice-warn">{t("rbac.integrationsRestrictedNotice")}</div>
        </div>
      </div>
    );
  }

  const cfInt = integrations.find((i) => (i.kind || i.provider) === "cloudflare");
  const cfConnected = Boolean(cfInt && (cfInt.enabled !== false || cfInt.status === "connected" || zones.length > 0));
  const cfAccountId =
    (cfInt?.state?.account_id as string | undefined) || zones[0]?.account_id || null;

  const copyText = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      pushToast("success", t("common.copied"));
    } catch {
      pushToast("error", t("common.copyFailed"));
    }
  };

  // Cloudflare handlers
  const handleCfTemplateUrl = async () => {
    try {
      const res = await apiFetch<{ url: string }>("/api/integrations/cloudflare/template-url");
      if (res?.url) window.open(res.url, "_blank", "noopener,noreferrer");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleCfConnect = async (e: Event) => {
    e.preventDefault();
    setCfBusy(true);
    try {
      await apiJson("POST", "/api/integrations/cloudflare/connect", { token: cfToken.trim() });
      pushToast("success", t("integrations.cfConnectedBadge"));
      setCfToken("");
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setCfBusy(false);
    }
  };

  const handleCfDisconnect = async () => {
    try {
      await apiJson("DELETE", "/api/integrations/cloudflare");
      pushToast("success", t("common.deleted"));
      setZones([]);
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleCfAction = async (path: string, body: Record<string, unknown>) => {
    setCfBusy(true);
    try {
      const res = await apiJson<{ message?: string; status?: string }>("POST", path, body);
      pushToast("success", res?.message || t("common.saved"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setCfBusy(false);
    }
  };

  // Secrets / KeyHybrid handlers
  const handleSetupManagedKh = async () => {
    try {
      await apiJson("POST", "/api/secrets/keyhybrid/setup-managed", {});
      pushToast("success", t("integrations.khManagedDone"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddProvider = async (e: Event) => {
    e.preventDefault();
    let extraCfg: Record<string, unknown> = {};
    if (provExtra.trim()) {
      try {
        extraCfg = JSON.parse(provExtra);
      } catch (err) {
        pushToast("error", (err as Error).message);
        return;
      }
    }
    try {
      await apiJson("POST", "/api/secrets/providers", {
        name: provName.trim(),
        kind: provKind,
        config: {
          url: provUrl.trim() || undefined,
          token: provToken.trim(),
          ...extraCfg,
        },
      });
      pushToast("success", t("common.created"));
      setProvName("");
      setProvUrl("");
      setProvToken("");
      setProvExtra("");
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleTestProvider = async (id: number) => {
    try {
      const res = await apiJson<{ ok?: boolean; status?: string }>("POST", `/api/secrets/providers/${id}/test`);
      pushToast("success", t("integrations.providerOk", { status: res?.status || (res?.ok ? "OK" : "-") }));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleListProviderKeys = async (id: number) => {
    try {
      const res = await apiFetch<unknown>(`/api/secrets/providers/${id}/keys`);
      const list = extractArray<string>(res, ["keys"]);
      setKeysPreview(t("integrations.keysFound", { count: list.length, keys: list.join(", ") || "-" }));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteProvider = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/secrets/providers/${id}`);
      pushToast("success", t("common.deleted"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  // GitHub App handlers
  const handleCreateGhApp = async () => {
    try {
      await openAuthenticatedFlow("/api/integrations/github/manifest");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteGhApp = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/integrations/github/${id}`);
      pushToast("success", t("common.deleted"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  // Multi-server & Tailscale handlers
  const handleAddNode = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/nodes", {
        name: nodeName.trim(),
        address: nodeAddr.trim(),
        agent_url: nodeAgentUrl.trim(),
        token: nodeToken.trim(),
        tailscale_ip: nodeTsIp.trim() || null,
        role: nodeRole,
      });
      pushToast("success", t("common.created"));
      setNodeName("");
      setNodeAddr("");
      setNodeAgentUrl("");
      setNodeToken("");
      setNodeTsIp("");
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleCheckNode = async (id: number) => {
    try {
      await apiJson("POST", `/api/nodes/${id}/check`);
      pushToast("success", t("common.updated"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteNode = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/nodes/${id}`);
      pushToast("success", t("common.deleted"));
      void loadAll();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleGenerateTsScript = async (e: Event) => {
    e.preventDefault();
    try {
      const res = await apiJson<{ script: string }>("POST", "/api/integrations/tailscale/bootstrap-script", {
        auth_key: tsAuthKey.trim(),
        hostname: tsHostname.trim(),
        tags: tsTags.trim() || undefined,
      });
      setTsScript(res.script || "");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const mcpEndpoint = `${window.location.origin}/mcp`;
  const mcpConfig = JSON.stringify(
    {
      mcpServers: {
        cais: {
          url: mcpEndpoint,
          headers: { Authorization: "Bearer <CAIS_API_TOKEN>" },
        },
      },
    },
    null,
    2,
  );

  const secretProviderOptions: SelectOption[] = [
    { value: "keyhybrid", label: "KeyHybrid" },
    { value: "infisical", label: "Infisical" },
    { value: "doppler", label: "Doppler" },
    { value: "hashicorp_vault", label: "HashiCorp Vault / OpenBao" },
    { value: "onepassword", label: "1Password Connect" },
  ];

  const nodeRoleOptions: SelectOption[] = [
    { value: "both", label: t("integrations.roleBoth") },
    { value: "deployment", label: t("integrations.roleDeployment") },
    { value: "build", label: t("integrations.roleBuild") },
  ];

  const zoneOptions: SelectOption[] = zones.map((z) => ({
    value: z.zone_id,
    label: z.name,
    hint: t("integrations.cfZoneRecords", { count: z.record_count }),
  }));

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <div class="kicker">CF · KEYHYBRID · GITHUB · MESH · MCP</div>
          <h1 class="page-title serif-title">{t("integrations.title")}</h1>
          <p class="page-subtitle">{t("integrations.subtitle")}</p>
        </div>
        <div class="header-actions">
          {readOnly ? (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          ) : (
            !canEditIntegrations && (
              <span class="badge badge-readonly">
                <Icon name="eye" size={12} />
                <span>{t("rbac.readOnlySectionPill")}</span>
              </span>
            )
          )}
          <button type="button" class="btn btn-sm" onClick={() => void loadAll()}>
            <Icon name="refresh" size={14} />
            <span>{t("common.refresh")}</span>
          </button>
        </div>
      </div>

      {/* 1. Suíte Cloudflare Gratuita */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">01 · CLOUDFLARE 1-TOKEN</div>
            <div class="row" style={{ gap: "8px", marginBottom: "4px" }}>
              <Icon name="globe" size={18} />
              <h2 class="card-title serif-title" style={{ margin: 0 }}>
                {t("integrations.cfSectionTitle")}
              </h2>
            </div>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("integrations.cfSectionDesc")}
            </p>
          </div>
          <div class="row" style={{ gap: "8px" }}>
            <StatusBadge
              tone={cfConnected ? "ok" : "neutral"}
              label={cfConnected ? t("integrations.cfConnectedBadge") : t("integrations.statusAvailable")}
            />
            {cfConnected && canDeleteIntegrations && (
              <button type="button" class="btn btn-danger btn-sm" onClick={() => void handleCfDisconnect()}>
                {t("integrations.cfDisconnectBtn")}
              </button>
            )}
          </div>
        </div>

        {canEditIntegrations && (
        <>
        <div class="row">
          <button type="button" class="btn btn-sm" onClick={() => void handleCfTemplateUrl()}>
            <Icon name="external" size={14} />
            <span>{t("integrations.cfGenerateTokenBtn")}</span>
          </button>
          {cfAccountId && (
            <span class="badge mono tabular-nums">
              {t("integrations.cfAccountId")}: {cfAccountId}
            </span>
          )}
        </div>

        <form class="row" onSubmit={handleCfConnect}>
          <input
            class="input mono"
            style={{ flex: 1 }}
            type="password"
            required
            aria-label={t("integrations.cfTokenLabel")}
            placeholder={t("integrations.cfTokenPlaceholder")}
            value={cfToken}
            onInput={(e) => setCfToken((e.target as HTMLInputElement).value)}
          />
          <button type="submit" class="btn btn-primary btn-sm" disabled={cfBusy}>
            {t("integrations.cfConnectBtn")}
          </button>
        </form>
        </>
        )}

        <div class="stack" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)", gap: "10px" }}>
          <div class="row-between">
            <div class="field-label">{t("integrations.cfZonesTitle")}</div>
            {zones.length > 1 && (
              <div style={{ minWidth: "220px" }}>
                <SelectMenu
                  size="sm"
                  align="end"
                  value={cfZoneId || null}
                  options={zoneOptions}
                  searchable={zoneOptions.length >= 8}
                  ariaLabel={t("integrations.cfZonesTitle")}
                  onChange={setCfZoneId}
                />
              </div>
            )}
          </div>
          {zones.length === 0 ? (
            <p class="muted" style={{ margin: 0, fontSize: "12.5px" }}>
              {t("integrations.cfNoZones")}
            </p>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table class="table">
                <tbody>
                  {zones.map((z) => {
                    const nearLimit = z.record_count >= 170;
                    return (
                      <tr key={z.zone_id}>
                        <td class="mono" style={{ fontWeight: 650 }}>
                          {z.name}
                        </td>
                        <td class="mono tabular-nums muted">{z.zone_id}</td>
                        <td style={{ textAlign: "right" }}>
                          <span class={`badge mono tabular-nums${nearLimit ? " badge-warn" : ""}`}>
                            {t("integrations.cfZoneRecords", { count: z.record_count })}
                          </span>
                          {nearLimit && (
                            <span class="muted" style={{ fontSize: "11.5px", marginLeft: "8px" }}>
                              {t("integrations.cfZoneLimitWarn")}
                            </span>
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

        {canEditIntegrations && (
        <>
        <div class="grid-2" style={{ gap: "20px" }}>
          {/* Tunnel */}
          <div class="stack" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)", gap: "10px" }}>
            <div class="row-between">
              <strong style={{ fontSize: "14px" }}>{t("integrations.cfTunnelTitle")}</strong>
              <button
                type="button"
                class="btn btn-sm"
                disabled={cfBusy}
                onClick={() =>
                  void handleCfAction("/api/integrations/cloudflare/tunnel/setup", {
                    zone_id: cfZoneId || undefined,
                  })
                }
              >
                {t("integrations.cfTunnelSetupBtn")}
              </button>
            </div>
            <div class="notice notice-warn" style={{ fontSize: "12.5px" }}>
              {t("integrations.cfTunnelWarning")}
            </div>
          </div>

          {/* R2 */}
          <div class="stack" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)", gap: "10px" }}>
            <strong style={{ fontSize: "14px" }}>{t("integrations.cfR2Title")}</strong>
            <div class="row">
              <input
                class="input mono"
                style={{ flex: 1 }}
                placeholder={t("integrations.cfR2BucketPlaceholder")}
                value={r2Bucket}
                onInput={(e) => setR2Bucket((e.target as HTMLInputElement).value)}
              />
              <button
                type="button"
                class="btn btn-sm"
                disabled={cfBusy || !r2Bucket.trim()}
                onClick={() =>
                  void handleCfAction("/api/integrations/cloudflare/r2/setup", {
                    bucket: r2Bucket.trim(),
                  })
                }
              >
                {t("integrations.cfR2SetupBtn")}
              </button>
            </div>
            <div class="notice" style={{ fontSize: "12.5px" }}>
              {t("integrations.cfR2Note")}
            </div>
          </div>

          {/* Origin CA */}
          <div class="stack" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)", gap: "10px" }}>
            <strong style={{ fontSize: "14px" }}>{t("integrations.cfOriginCaTitle")}</strong>
            <div class="row">
              <input
                class="input mono"
                style={{ flex: 1 }}
                placeholder={t("integrations.cfOriginCaDomainsPlaceholder")}
                value={originDomains}
                onInput={(e) => setOriginDomains((e.target as HTMLInputElement).value)}
              />
              <button
                type="button"
                class="btn btn-sm"
                disabled={cfBusy || !originDomains.trim()}
                onClick={() =>
                  void handleCfAction("/api/integrations/cloudflare/origin-ca", {
                    zone_id: cfZoneId || undefined,
                    domains: originDomains
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              >
                {t("integrations.cfOriginCaBtn")}
              </button>
            </div>
          </div>

          {/* Zero Trust Access */}
          <div class="stack" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)", gap: "10px" }}>
            <div>
              <strong style={{ fontSize: "14px" }}>{t("integrations.cfAccessTitle")}</strong>
              <p class="muted" style={{ margin: "2px 0 0", fontSize: "12.5px" }}>
                {t("integrations.cfAccessNote")}
              </p>
            </div>
            <div class="row">
              <input
                class="input mono"
                style={{ flex: 1 }}
                placeholder={t("integrations.cfAccessDomainPlaceholder")}
                value={accessDomain}
                onInput={(e) => setAccessDomain((e.target as HTMLInputElement).value)}
              />
              <button
                type="button"
                class="btn btn-sm"
                disabled={cfBusy || !accessDomain.trim()}
                onClick={() =>
                  void handleCfAction("/api/integrations/cloudflare/access/toggle", {
                    enabled: true,
                    domain: accessDomain.trim(),
                    zone_id: cfZoneId || undefined,
                  })
                }
              >
                {t("integrations.cfAccessEnableBtn")}
              </button>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                disabled={cfBusy || !accessDomain.trim()}
                onClick={() =>
                  void handleCfAction("/api/integrations/cloudflare/access/toggle", {
                    enabled: false,
                    domain: accessDomain.trim(),
                    zone_id: cfZoneId || undefined,
                  })
                }
              >
                {t("integrations.cfAccessDisableBtn")}
              </button>
            </div>
          </div>
        </div>

        {/* DNS Auto-Sync & Purge */}
        <div class="row-between" style={{ paddingTop: "14px", borderTop: "1px solid var(--border)" }}>
          <div>
            <strong style={{ fontSize: "14px" }}>{t("integrations.cfDnsSyncTitle")}</strong>
            <p class="muted" style={{ margin: "2px 0 0", fontSize: "12.5px" }}>
              {t("integrations.cfDnsSyncNote")}
            </p>
          </div>
          <div class="row">
            <input
              class="input mono"
              style={{ width: "220px" }}
              placeholder={t("integrations.cfDnsDomainPlaceholder")}
              value={dnsDomain}
              onInput={(e) => setDnsDomain((e.target as HTMLInputElement).value)}
            />
            <button
              type="button"
              class="btn btn-sm"
              disabled={cfBusy}
              onClick={() =>
                void handleCfAction("/api/integrations/cloudflare/dns/sync", {
                  zone_id: cfZoneId || undefined,
                  domain: dnsDomain.trim() || undefined,
                })
              }
            >
              {t("integrations.cfDnsSyncBtn")}
            </button>
          </div>
        </div>
        </>
        )}
      </section>

      {/* 2. KeyHybrid & Cofres de Secrets */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">02 · ZERO-EXPOSURE SECRETS</div>
            <div class="row" style={{ gap: "8px", marginBottom: "4px" }}>
              <Icon name="key" size={18} />
              <h2 class="card-title serif-title" style={{ margin: 0 }}>
                {t("integrations.secretsTitle")}
              </h2>
            </div>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("integrations.secretsDesc")}
            </p>
          </div>
          {canEditSecrets && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => void handleSetupManagedKh()}>
              <Icon name="shield" size={14} />
              <span>{t("integrations.khSetupManagedBtn")}</span>
            </button>
          )}
        </div>

        <div class="notice" style={{ fontSize: "12.5px" }}>
          {t("integrations.khManagedNote")}
        </div>

        {canEditSecrets && (
        <form class="stack" onSubmit={handleAddProvider} style={{ paddingTop: "14px", borderTop: "1px solid var(--border)" }}>
          <div class="grid-3">
            <input
              class="input"
              required
              placeholder={t("integrations.providerNamePlaceholder")}
              value={provName}
              onInput={(e) => setProvName((e.target as HTMLInputElement).value)}
            />
            <SelectMenu
              ariaLabel={t("integrations.providerKind")}
              value={provKind}
              options={secretProviderOptions}
              onChange={(v) => setProvKind(v as SecretProviderKind)}
            />
            <input
              class="input mono"
              placeholder={t("integrations.providerUrl")}
              value={provUrl}
              onInput={(e) => setProvUrl((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="grid-2">
            <input
              class="input mono"
              type="password"
              required
              placeholder={t("integrations.providerToken")}
              value={provToken}
              onInput={(e) => setProvToken((e.target as HTMLInputElement).value)}
            />
            <div class="row">
              <input
                class="input mono"
                style={{ flex: 1 }}
                placeholder={t("integrations.providerExtra")}
                value={provExtra}
                onInput={(e) => setProvExtra((e.target as HTMLInputElement).value)}
              />
              <button type="submit" class="btn btn-sm">
                <Icon name="plus" size={14} />
                <span>{t("integrations.addProviderBtn")}</span>
              </button>
            </div>
          </div>
        </form>
        )}

        {keysPreview && <div class="notice mono">{keysPreview}</div>}

        {providers.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("integrations.noProviders")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {providers.map((p) => (
                  <tr key={p.id}>
                    <td style={{ fontWeight: 650 }}>{p.name}</td>
                    <td>
                      <span class="badge mono">{p.kind}</span>
                    </td>
                    <td>
                      <StatusBadge
                        tone={p.enabled ? "ok" : "neutral"}
                        label={p.enabled ? t("common.enabled") : t("common.disabled")}
                      />
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <div class="row" style={{ justifyContent: "flex-end", gap: "6px" }}>
                        {canEditSecrets && (
                          <button type="button" class="btn btn-sm" onClick={() => void handleTestProvider(p.id)}>
                            {t("integrations.testProviderBtn")}
                          </button>
                        )}
                        {canReadSecrets && (
                          <button type="button" class="btn btn-sm" onClick={() => void handleListProviderKeys(p.id)}>
                            {t("integrations.listKeysBtn")}
                          </button>
                        )}
                        {canDeleteSecrets && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            aria-label={t("common.delete")}
                            onClick={() => void handleDeleteProvider(p.id)}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. GitHub App 1-Clique */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">03 · MANIFEST FLOW</div>
            <h2 class="card-title serif-title" style={{ marginBottom: "4px" }}>
              {t("integrations.ghSectionTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("integrations.ghSectionDesc")}
            </p>
          </div>
          {canEditIntegrations && (
            <button type="button" class="btn btn-primary btn-sm" onClick={() => void handleCreateGhApp()}>
              <Icon name="external" size={14} />
              <span>{t("integrations.ghCreateBtn")}</span>
            </button>
          )}
        </div>

        {ghApps.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("integrations.ghNoApps")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {ghApps.map((g) => (
                  <tr key={g.id}>
                    <td style={{ fontWeight: 650 }}>
                      <a href={g.html_url} target="_blank" rel="noopener noreferrer">
                        {g.name}
                      </a>
                      <span class="muted mono" style={{ marginLeft: "8px", fontSize: "12px" }}>
                        ({g.slug})
                      </span>
                    </td>
                    <td>
                      <StatusBadge
                        tone={g.installation_id ? "ok" : "warn"}
                        label={
                          g.installation_id
                            ? t("integrations.ghInstallation", { id: g.installation_id })
                            : t("integrations.ghUninstalled")
                        }
                      />
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canDeleteIntegrations && (
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteGhApp(g.id)}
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
      </section>

      {/* 4. Multi-Server & Tailscale Mesh */}
      <section class="card stack">
        <div>
          <div class="kicker">04 · NODES & TAILNET</div>
          <div class="row" style={{ gap: "8px" }}>
            <Icon name="server" size={18} />
            <div>
              <h2 class="card-title serif-title" style={{ marginBottom: "2px" }}>
                {t("integrations.nodesSectionTitle")}
              </h2>
              <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
                {t("integrations.nodesSectionDesc")}
              </p>
            </div>
          </div>
        </div>

        {canEditNodes && (
        <form class="stack" onSubmit={handleAddNode}>
          <div class="grid-3">
            <input
              class="input"
              required
              placeholder={t("integrations.nodeName")}
              value={nodeName}
              onInput={(e) => setNodeName((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono tabular-nums"
              required
              placeholder={t("integrations.nodeAddress")}
              value={nodeAddr}
              onInput={(e) => setNodeAddr((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono tabular-nums"
              required
              placeholder={t("integrations.nodeAgentUrl")}
              value={nodeAgentUrl}
              onInput={(e) => setNodeAgentUrl((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="grid-3">
            <input
              class="input mono"
              type="password"
              required
              placeholder={t("integrations.nodeToken")}
              value={nodeToken}
              onInput={(e) => setNodeToken((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono tabular-nums"
              placeholder={t("integrations.nodeTailscaleIp")}
              value={nodeTsIp}
              onInput={(e) => setNodeTsIp((e.target as HTMLInputElement).value)}
            />
            <div class="row">
              <div style={{ flex: 1 }}>
                <SelectMenu
                  ariaLabel={t("integrations.nodeRole")}
                  value={nodeRole}
                  options={nodeRoleOptions}
                  onChange={(v) => setNodeRole(v as "deployment" | "build" | "both")}
                />
              </div>
              <button type="submit" class="btn btn-primary btn-sm">
                <Icon name="plus" size={14} />
                <span>{t("integrations.addNodeBtn")}</span>
              </button>
            </div>
          </div>
        </form>
        )}

        {nodes.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("integrations.noNodes")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {nodes.map((node) => (
                  <tr key={node.id}>
                    <td>
                      <div style={{ fontWeight: 650 }}>{node.name}</div>
                      <div class="mono tabular-nums muted" style={{ fontSize: "12px" }}>
                        {node.agent_url}
                        {node.tailscale_ip ? ` · ${node.tailscale_ip}` : ""}
                      </div>
                    </td>
                    <td>
                      <span class="badge mono">{node.role}</span>
                    </td>
                    <td>
                      <StatusBadge
                        tone={node.status === "online" || node.status === "healthy" ? "ok" : "neutral"}
                        label={node.status}
                      />
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <div class="row" style={{ justifyContent: "flex-end", gap: "6px" }}>
                        {canEditNodes && (
                          <button type="button" class="btn btn-sm" onClick={() => void handleCheckNode(node.id)}>
                            {t("integrations.checkNodeBtn")}
                          </button>
                        )}
                        {canDeleteNodes && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            aria-label={t("common.delete")}
                            onClick={() => void handleDeleteNode(node.id)}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {canEditNodes && (
        <div class="stack" style={{ paddingTop: "16px", borderTop: "1px solid var(--border)" }}>
          <div>
            <div class="kicker">TAILSCALE · BOOTSTRAP</div>
            <strong style={{ fontSize: "14px" }}>{t("integrations.tsSectionTitle")}</strong>
            <p class="muted" style={{ margin: "2px 0 0", fontSize: "12.5px" }}>
              {t("integrations.tsNote")}
            </p>
          </div>
          <form class="row" onSubmit={handleGenerateTsScript}>
            <input
              class="input mono"
              style={{ flex: "1.4 1 180px" }}
              type="password"
              required
              placeholder={t("integrations.tsAuthKey")}
              value={tsAuthKey}
              onInput={(e) => setTsAuthKey((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono"
              style={{ flex: "1 1 140px" }}
              required
              placeholder={t("integrations.tsHostname")}
              value={tsHostname}
              onInput={(e) => setTsHostname((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono"
              style={{ flex: "1 1 140px" }}
              placeholder={t("integrations.tsTags")}
              value={tsTags}
              onInput={(e) => setTsTags((e.target as HTMLInputElement).value)}
            />
            <button type="submit" class="btn btn-sm">
              {t("integrations.tsGenerateBtn")}
            </button>
          </form>
          {tsScript && (
            <div class="stack" style={{ gap: "6px" }}>
              <pre class="terminal-surface" style={{ height: "130px", margin: 0 }}>
                {tsScript}
              </pre>
              <div class="row" style={{ justifyContent: "flex-end" }}>
                <button type="button" class="btn btn-sm" onClick={() => void copyText(tsScript)}>
                  <Icon name="copy" size={13} />
                  <span>{t("common.copy")}</span>
                </button>
              </div>
            </div>
          )}
        </div>
        )}
      </section>

      {/* 5. MCP Server */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">05 · JSON-RPC 2.0 · MCP</div>
            <h2 class="card-title serif-title" style={{ marginBottom: "4px" }}>
              {t("integrations.mcpTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("integrations.mcpDesc")}
            </p>
          </div>
          <button type="button" class="btn btn-sm" onClick={() => void copyText(mcpConfig)}>
            <Icon name="copy" size={13} />
            <span>{t("common.copy")}</span>
          </button>
        </div>
        <div class="row">
          <span class="field-label">{t("integrations.mcpEndpointLabel")}:</span>
          <code class="mono tabular-nums">{mcpEndpoint}</code>
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => void copyText(mcpEndpoint)}>
            <Icon name="copy" size={12} />
          </button>
        </div>
        <div class="muted mono" style={{ fontSize: "12px" }}>
          {t("integrations.mcpToolsList")}
        </div>
        <pre class="terminal-surface" style={{ height: "140px", margin: 0 }}>
          {mcpConfig}
        </pre>
      </section>
    </div>
  );
}
