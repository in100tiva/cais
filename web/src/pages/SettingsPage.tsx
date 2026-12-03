import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { GitHubIcon, GoogleIcon, Icon } from "../components/Icon";
import { LangCardsSelector } from "../components/LangSelector";
import { CrudChips, useResourceLabel } from "../components/RbacChips";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { applyBackendLocale, useI18n } from "../i18n";
import {
  buildFallbackRbacMatrix,
  canAccessSettings,
  normalizeRole,
  roleLabelKey,
} from "../lib/rbac";
import type {
  ApiTokenItem,
  AuditLogItem,
  CleanupReport,
  OAuthConfigResponse,
  OAuthProviderConfig,
  RbacMatrixResponse,
  Registry,
  SettingsData,
  UserInfo,
} from "../types";

interface OAuthFormState {
  enabled: boolean;
  clientId: string;
  clientSecret: string;
  hasClientSecret: boolean;
  callbackUrl: string;
  fromEnv: boolean;
}

const DEFAULT_OAUTH_FORM = (provider: "github" | "google"): OAuthFormState => ({
  enabled: false,
  clientId: "",
  clientSecret: "",
  hasClientSecret: false,
  callbackUrl: `${window.location.origin}/api/auth/oauth/${provider}/callback`,
  fromEnv: false,
});

export function SettingsPage({
  currentUser,
  onNavigate,
}: {
  currentUser: UserInfo | null;
  onUserUpdated?: (user: UserInfo) => void;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const getResourceLabel = useResourceLabel();
  const allowed = canAccessSettings(currentUser);
  const currentRole = normalizeRole(currentUser?.role);

  const [settings, setSettings] = useState<SettingsData>({
    hook_domain: null,
    hook_url: null,
    trusted_proxies: null,
  });
  const [hookDomain, setHookDomain] = useState("");
  const [appsBaseDomain, setAppsBaseDomain] = useState("");
  const [trustedProxies, setTrustedProxies] = useState("");
  const [cfTeamDomain, setCfTeamDomain] = useState("");
  const [cfAud, setCfAud] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);

  // Login Social (OAuth GitHub & Google)
  const [oauthForms, setOauthForms] = useState<Record<"github" | "google", OAuthFormState>>({
    github: DEFAULT_OAUTH_FORM("github"),
    google: DEFAULT_OAUTH_FORM("google"),
  });
  const [savingOAuth, setSavingOAuth] = useState<string | null>(null);

  const [registries, setRegistries] = useState<Registry[]>([]);
  const [regName, setRegName] = useState("");
  const [regUrl, setRegUrl] = useState("");
  const [regUser, setRegUser] = useState("");
  const [regPass, setRegPass] = useState("");

  const [users, setUsers] = useState<UserInfo[]>([]);
  const [userName, setUserName] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [userRole, setUserRole] = useState("developer");
  const [rbacMatrix, setRbacMatrix] = useState<RbacMatrixResponse>(buildFallbackRbacMatrix);

  const [tokens, setTokens] = useState<ApiTokenItem[]>([]);
  const [tokName, setTokName] = useState("");
  const [tokScope, setTokScope] = useState("deploy");
  const [newTokenPlain, setNewTokenPlain] = useState<string | null>(null);

  const [audit, setAudit] = useState<AuditLogItem[]>([]);
  const [cleanupOut, setCleanupOut] = useState<string | null>(null);

  const applyOAuthConfig = useCallback((list: OAuthProviderConfig[]) => {
    setOauthForms((prev) => {
      const next = { ...prev };
      for (const item of list) {
        if (item.provider === "github" || item.provider === "google") {
          next[item.provider] = {
            enabled: Boolean(item.enabled),
            clientId: item.client_id || "",
            clientSecret: "",
            hasClientSecret: Boolean(item.has_client_secret),
            callbackUrl:
              item.callback_url ||
              `${window.location.origin}/api/auth/oauth/${item.provider}/callback`,
            fromEnv: Boolean(item.from_env),
          };
        }
      }
      return next;
    });
  }, []);

  const load = useCallback(async () => {
    if (!allowed) return;
    const [sRes, oRes, rRes, uRes, mRes, tRes, aRes] = await Promise.allSettled([
      apiFetch<SettingsData>("/api/settings"),
      apiFetch<OAuthConfigResponse>("/api/auth/oauth/config"),
      apiFetch<unknown>("/api/registries"),
      apiFetch<unknown>("/api/users"),
      apiFetch<RbacMatrixResponse>("/api/rbac/matrix"),
      apiFetch<unknown>("/api/tokens"),
      apiFetch<unknown>("/api/audit"),
    ]);
    if (sRes.status === "fulfilled") {
      setSettings(sRes.value);
      setHookDomain(sRes.value.hook_domain || "");
      setAppsBaseDomain(sRes.value.apps_base_domain || "");
      setTrustedProxies(sRes.value.trusted_proxies || "");
      setCfTeamDomain(sRes.value.cf_access_team_domain || "");
      setCfAud(sRes.value.cf_access_aud || "");
      if (sRes.value.language) applyBackendLocale(sRes.value.language);
    }
    if (oRes.status === "fulfilled" && Array.isArray(oRes.value?.providers)) {
      applyOAuthConfig(oRes.value.providers);
    }
    if (rRes.status === "fulfilled") setRegistries(extractArray<Registry>(rRes.value, ["registries"]));
    if (uRes.status === "fulfilled") setUsers(extractArray<UserInfo>(uRes.value, ["users"]));
    if (mRes.status === "fulfilled" && mRes.value?.resources?.length) {
      setRbacMatrix(mRes.value);
    }
    if (tRes.status === "fulfilled") setTokens(extractArray<ApiTokenItem>(tRes.value, ["tokens"]));
    if (aRes.status === "fulfilled") setAudit(extractArray<AuditLogItem>(aRes.value, ["audit", "logs"]));
  }, [allowed, applyOAuthConfig]);

  useEffect(() => {
    void load();
  }, [load]);

  const copyText = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      pushToast("success", t("common.copied"));
    } catch {
      pushToast("error", t("common.copyFailed"));
    }
  };

  const handleSaveOAuthProvider = async (provider: "github" | "google", e: Event) => {
    e.preventDefault();
    const form = oauthForms[provider];
    setSavingOAuth(provider);
    try {
      const payload: Record<string, unknown> = {
        enabled: form.enabled,
        client_id: form.clientId.trim(),
      };
      if (form.clientSecret.trim()) {
        payload.client_secret = form.clientSecret.trim();
      }
      await apiJson("PUT", `/api/auth/oauth/config/${provider}`, payload);
      pushToast("success", t("common.saved"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSavingOAuth(null);
    }
  };

  const handleSaveInstance = async (e: Event) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const updated = await apiJson<SettingsData>("PUT", "/api/settings", {
        hook_domain: hookDomain.trim() || null,
        apps_base_domain: appsBaseDomain.trim() || null,
        trusted_proxies: trustedProxies.trim() || null,
        cf_access_team_domain: cfTeamDomain.trim() || null,
        cf_access_aud: cfAud.trim() || null,
      });
      setSettings(updated);
      pushToast("success", t("common.saved"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setSavingSettings(false);
    }
  };

  const handleAddRegistry = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/registries", {
        name: regName.trim(),
        url: regUrl.trim(),
        username: regUser.trim(),
        password: regPass,
      });
      pushToast("success", t("common.created"));
      setRegName("");
      setRegUrl("");
      setRegUser("");
      setRegPass("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteRegistry = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/registries/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddUser = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/users", {
        name: userName.trim(),
        email: userEmail.trim(),
        role: userRole,
      });
      pushToast("success", t("common.created"));
      setUserName("");
      setUserEmail("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleChangeUserRole = async (target: UserInfo, nextRole: string) => {
    if (!target.id || normalizeRole(target.role) === nextRole) return;
    try {
      await apiJson("PATCH", `/api/users/${target.id}`, { role: nextRole });
      pushToast("success", t("common.updated"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteUser = async (target: UserInfo) => {
    if (!target.id) return;
    const label = target.name || target.email || `#${target.id}`;
    if (!window.confirm(t("common.confirmDelete", { name: label }))) return;
    try {
      await apiJson("DELETE", `/api/users/${target.id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddToken = async (e: Event) => {
    e.preventDefault();
    try {
      const res = await apiJson<{ token?: string }>("POST", "/api/tokens", {
        name: tokName.trim(),
        scope: tokScope,
      });
      if (res?.token) setNewTokenPlain(res.token);
      pushToast("success", t("common.created"));
      setTokName("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteToken = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/tokens/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleCleanup = async (force: boolean) => {
    try {
      const res = await apiJson<CleanupReport>("POST", "/api/cleanup", { force });
      setCleanupOut(res.output || t("settings.cleanupDone", { status: res.ran ? "OK" : "-" }));
      pushToast("success", t("settings.cleanupDone", { status: res.ran ? "OK" : "-" }));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  if (!allowed) {
    return (
      <div class="stack screen-in">
        <div class="page-header">
          <div>
            <div class="kicker">RBAC · RESTRICTED</div>
            <h1 class="page-title serif-title">{t("settings.title")}</h1>
          </div>
        </div>
        <div class="card stack">
          <div class="notice notice-warn">{t("rbac.adminOnlyNotice")}</div>
          <div class="row">
            <button type="button" class="btn btn-primary btn-sm" onClick={() => onNavigate("/account")}>
              <Icon name="user" size={14} />
              <span>{t("account.shortcutBtn")}</span>
            </button>
            <button type="button" class="btn btn-sm" onClick={() => onNavigate("/")}>
              <Icon name="back" size={14} />
              <span>{t("nav.dashboard")}</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  const roleOptions: SelectOption[] = [
    ...(currentRole === "owner" ? [{ value: "owner", label: t("rbac.roleOwner") }] : []),
    { value: "admin", label: t("rbac.roleAdmin") },
    { value: "developer", label: t("rbac.roleDeveloper") },
    { value: "intern", label: t("rbac.roleIntern") },
  ];

  const scopeOptions: SelectOption[] = [
    { value: "read", label: t("settings.scopeRead") },
    { value: "deploy", label: t("settings.scopeDeploy") },
    { value: "write", label: t("settings.scopeWrite") },
    { value: "admin", label: t("settings.scopeAdmin") },
  ];

  const oauthMeta: Array<{
    key: "github" | "google";
    title: string;
    noteKey: string;
  }> = [
    { key: "github", title: "GitHub OAuth", noteKey: "settings.oauthGithubHint" },
    { key: "google", title: "Google OAuth", noteKey: "settings.oauthGoogleHint" },
  ];

  const matrixRoles = rbacMatrix.roles.length
    ? rbacMatrix.roles
    : buildFallbackRbacMatrix().roles;

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <div class="kicker">INSTANCE · OAUTH · RBAC · AUDIT</div>
          <h1 class="page-title serif-title">{t("settings.title")}</h1>
          <p class="page-subtitle">{t("settings.subtitle")}</p>
        </div>
        <div class="header-actions">
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/account")}>
            <Icon name="shield" size={14} />
            <span>{t("account.shortcutBtn")}</span>
          </button>
        </div>
      </div>

      {/* 01. Idioma */}
      <div class="card stack">
        <div>
          <div class="kicker">01 · LOCALE</div>
          <h2 class="card-title" style={{ marginBottom: "4px" }}>
            {t("settings.langTitle")}
          </h2>
          <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
            {t("settings.langDesc")}
          </p>
        </div>
        <LangCardsSelector />
      </div>

      {/* 02. Login Social (GitHub & Google OAuth) */}
      <div class="card stack">
        <div>
          <div class="kicker">02 · OAUTH2 · PKCE S256</div>
          <h2 class="card-title" style={{ marginBottom: "4px" }}>
            {t("settings.oauthTitle")}
          </h2>
          <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
            {t("settings.oauthSubtitle")}
          </p>
        </div>

        <div class="grid-2">
          {oauthMeta.map(({ key, title, noteKey }) => {
            const form = oauthForms[key];
            const updateField = (patch: Partial<OAuthFormState>) => {
              setOauthForms((prev) => ({
                ...prev,
                [key]: { ...prev[key], ...patch },
              }));
            };

            return (
              <form
                key={key}
                class="oauth-provider-box stack"
                onSubmit={(e) => void handleSaveOAuthProvider(key, e)}
              >
                <div class="row-between">
                  <div class="row" style={{ gap: "8px" }}>
                    {key === "github" ? <GitHubIcon size={18} /> : <GoogleIcon size={18} />}
                    <strong style={{ fontSize: "15px" }}>{title}</strong>
                    {form.fromEnv && <span class="badge mono">ENV</span>}
                  </div>
                  <StatusBadge
                    tone={form.enabled ? "ok" : "neutral"}
                    label={form.enabled ? t("common.enabled") : t("common.disabled")}
                  />
                </div>

                <Toggle
                  checked={form.enabled}
                  onChange={(enabled) => updateField({ enabled })}
                  label={t("settings.oauthEnableProvider", { provider: title })}
                />

                <div class="field">
                  <label class="field-label">{t("settings.oauthClientId")}</label>
                  <input
                    class="input mono"
                    placeholder={key === "github" ? "Ov23li..." : "1234567890-abc.apps.googleusercontent.com"}
                    value={form.clientId}
                    onInput={(e) =>
                      updateField({ clientId: (e.target as HTMLInputElement).value })
                    }
                  />
                </div>

                <div class="field">
                  <label class="field-label">{t("settings.oauthClientSecret")}</label>
                  <input
                    class="input mono"
                    type="password"
                    placeholder={
                      form.hasClientSecret
                        ? t("settings.oauthSecretKeep")
                        : t("settings.oauthSecretPlaceholder")
                    }
                    value={form.clientSecret}
                    onInput={(e) =>
                      updateField({ clientSecret: (e.target as HTMLInputElement).value })
                    }
                  />
                  {form.hasClientSecret && (
                    <span class="field-hint">{t("settings.oauthSecretKeepHint")}</span>
                  )}
                </div>

                <div class="field">
                  <label class="field-label">{t("settings.oauthCallbackUrl")}</label>
                  <div class="row">
                    <input
                      class="input mono"
                      style={{ flex: 1, minWidth: 0 }}
                      readOnly
                      value={form.callbackUrl}
                    />
                    <button
                      type="button"
                      class="btn btn-sm"
                      onClick={() => void copyText(form.callbackUrl)}
                    >
                      <Icon name="copy" size={13} />
                      <span>{t("common.copy")}</span>
                    </button>
                  </div>
                  <span class="field-hint">{t(noteKey)}</span>
                </div>

                <div class="row" style={{ justifyContent: "flex-end", marginTop: "auto" }}>
                  <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled={savingOAuth === key}
                  >
                    {savingOAuth === key ? t("common.saving") : t("common.save")}
                  </button>
                </div>
              </form>
            );
          })}
        </div>
      </div>

      {/* 03. Instância & Proxy */}
      <div class="card stack">
        <div>
          <div class="kicker">03 · PROXY & ZERO TRUST</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("settings.instanceTitle")}
          </h2>
        </div>
        <form class="stack" onSubmit={handleSaveInstance}>
          <div class="field">
            <label class="field-label" for="apps-base-domain">{t("settings.appsBaseDomain")}</label>
            <input
              id="apps-base-domain"
              class="input mono"
              placeholder="apps.example.com"
              value={appsBaseDomain}
              onInput={(e) => setAppsBaseDomain((e.target as HTMLInputElement).value)}
            />
            <span class="muted" style={{ fontSize: "12px" }}>{t("settings.appsBaseDomainHint")}</span>
          </div>
          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("settings.hookDomain")}</label>
              <input
                class="input mono"
                placeholder={t("settings.hookDomainPlaceholder")}
                value={hookDomain}
                onInput={(e) => setHookDomain((e.target as HTMLInputElement).value)}
              />
              {settings.hook_url && (
                <div class="row" style={{ marginTop: "4px" }}>
                  <span class="mono muted" style={{ fontSize: "12px" }}>
                    {t("settings.hookUrl")}: {settings.hook_url}
                  </span>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => void copyText(settings.hook_url!)}
                  >
                    <Icon name="copy" size={12} />
                    <span>{t("common.copy")}</span>
                  </button>
                </div>
              )}
            </div>
            <div class="field">
              <label class="field-label">{t("settings.trustedProxies")}</label>
              <input
                class="input mono tabular-nums"
                placeholder={t("settings.trustedProxiesPlaceholder")}
                value={trustedProxies}
                onInput={(e) => setTrustedProxies((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div style={{ paddingTop: "14px", borderTop: "1px solid var(--border)" }}>
            <strong style={{ fontSize: "13.5px" }}>{t("settings.cfAccessTitle")}</strong>
            <p class="muted" style={{ margin: "2px 0 10px", fontSize: "12.5px" }}>
              {t("settings.cfAccessDesc")}
            </p>
            <div class="grid-2">
              <div class="field">
                <label class="field-label">{t("settings.cfAccessTeamDomain")}</label>
                <input
                  class="input mono"
                  placeholder={t("settings.cfAccessTeamPlaceholder")}
                  value={cfTeamDomain}
                  onInput={(e) => setCfTeamDomain((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("settings.cfAccessAud")}</label>
                <input
                  class="input mono"
                  placeholder={t("settings.cfAccessAudPlaceholder")}
                  value={cfAud}
                  onInput={(e) => setCfAud((e.target as HTMLInputElement).value)}
                />
              </div>
            </div>
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="submit" class="btn btn-primary btn-sm" disabled={savingSettings}>
              {savingSettings ? t("common.saving") : t("common.save")}
            </button>
          </div>
        </form>
      </div>

      {/* 04. Registries Privados */}
      <div class="card stack">
        <div>
          <div class="kicker">04 · OCI REGISTRIES</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("settings.registriesTitle")}
          </h2>
        </div>
        <form class="grid-4" onSubmit={handleAddRegistry}>
          <input
            class="input"
            required
            placeholder={t("common.name")}
            value={regName}
            onInput={(e) => setRegName((e.target as HTMLInputElement).value)}
          />
          <input
            class="input mono"
            required
            placeholder={t("settings.registryUrl")}
            value={regUrl}
            onInput={(e) => setRegUrl((e.target as HTMLInputElement).value)}
          />
          <input
            class="input"
            required
            placeholder={t("settings.registryUser")}
            value={regUser}
            onInput={(e) => setRegUser((e.target as HTMLInputElement).value)}
          />
          <div class="row">
            <input
              class="input"
              style={{ flex: 1 }}
              type="password"
              required
              placeholder={t("settings.registryPass")}
              value={regPass}
              onInput={(e) => setRegPass((e.target as HTMLInputElement).value)}
            />
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("common.add")}</span>
            </button>
          </div>
        </form>

        {registries.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("settings.noRegistries")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {registries.map((r) => (
                  <tr key={r.id}>
                    <td style={{ fontWeight: 650 }}>{r.name}</td>
                    <td class="mono">{r.url}</td>
                    <td class="mono muted">{r.username || "-"}</td>
                    <td style={{ textAlign: "right" }}>
                      <button
                        type="button"
                        class="btn btn-ghost btn-icon btn-sm"
                        aria-label={t("common.delete")}
                        onClick={() => void handleDeleteRegistry(r.id)}
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 05. Equipe, Cargos & Permissões (CRUD) */}
      <div class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">05 · TEAM · RBAC · CRUD</div>
            <h2 class="card-title" style={{ margin: "4px 0 2px" }}>
              {t("settings.teamTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("settings.teamSubtitle")}
            </p>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            onClick={() => onNavigate("/account")}
          >
            <Icon name="lock" size={14} />
            <span>{t("settings.personal2faLink")}</span>
          </button>
        </div>

        {/* Convite passwordless */}
        <form class="grid-4" onSubmit={handleAddUser}>
          <input
            class="input"
            required
            placeholder={t("settings.userName")}
            value={userName}
            onInput={(e) => setUserName((e.target as HTMLInputElement).value)}
          />
          <input
            class="input"
            type="email"
            required
            placeholder={t("settings.userEmail")}
            value={userEmail}
            onInput={(e) => setUserEmail((e.target as HTMLInputElement).value)}
          />
          <SelectMenu
            value={userRole}
            options={roleOptions}
            onChange={setUserRole}
            ariaLabel={t("settings.userRole")}
          />
          <button type="submit" class="btn btn-primary btn-sm">
            <Icon name="plus" size={14} />
            <span>{t("settings.inviteUserBtn")}</span>
          </button>
        </form>

        {/* Lista de membros */}
        {users.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("settings.noUsers")}
          </p>
        ) : (
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>{t("settings.memberCol")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("settings.identitiesCol")}</th>
                  <th>2FA</th>
                  <th>{t("settings.userRole")}</th>
                  <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u, idx) => {
                  const normRole = normalizeRole(u.role);
                  const isSelf = Boolean(currentUser?.id && u.id === currentUser.id);
                  const isProtectedOwner = normRole === "owner" && currentRole !== "owner";
                  const roleLocked = isSelf || isProtectedOwner;
                  const providersList = Array.isArray(u.providers) ? u.providers : [];
                  const memberInitial = (u.name || u.email || "U").trim().charAt(0).toUpperCase();
                  const inlineRoleOptions: SelectOption[] =
                    normRole === "owner" && currentRole !== "owner"
                      ? [{ value: "owner", label: t("rbac.roleOwner") }, ...roleOptions]
                      : roleOptions;

                  return (
                    <tr key={u.id ?? idx}>
                      <td>
                        <div class="row" style={{ gap: "10px", flexWrap: "nowrap" }}>
                          {u.avatar_url ? (
                            <img
                              src={u.avatar_url}
                              alt={u.name || u.email || "user"}
                              class="member-avatar-img"
                            />
                          ) : (
                            <span class="member-avatar-fallback" aria-hidden="true">
                              {memberInitial}
                            </span>
                          )}
                          <div style={{ minWidth: 0 }}>
                            <div style={{ fontWeight: 650 }}>
                              {u.name || u.email}
                              {isSelf && (
                                <span class="badge" style={{ marginLeft: "6px" }}>
                                  {t("settings.youBadge")}
                                </span>
                              )}
                            </div>
                            {u.email && (
                              <div class="muted mono" style={{ fontSize: "12px" }}>
                                {u.email}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <StatusBadge
                          tone={u.status === "invited" ? "warn" : "ok"}
                          label={
                            u.status === "invited"
                              ? t("settings.statusInvited")
                              : t("settings.statusActive")
                          }
                        />
                      </td>
                      <td>
                        {providersList.length === 0 ? (
                          <span class="muted" style={{ fontSize: "12px" }}>
                            -
                          </span>
                        ) : (
                          <div class="row" style={{ gap: "4px" }}>
                            {providersList.map((prov) => (
                              <span key={prov} class="badge">
                                {prov === "github" ? (
                                  <GitHubIcon size={11} />
                                ) : (
                                  <GoogleIcon size={11} />
                                )}
                                <span>{prov === "github" ? "GitHub" : "Google"}</span>
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <StatusBadge
                          tone={u.totp_enabled ? "ok" : "neutral"}
                          label={u.totp_enabled ? "2FA" : "-"}
                        />
                      </td>
                      <td style={{ minWidth: "165px" }}>
                        <SelectMenu
                          size="sm"
                          value={normRole}
                          options={inlineRoleOptions}
                          disabled={roleLocked}
                          onChange={(next) => void handleChangeUserRole(u, next)}
                          ariaLabel={`${t("settings.userRole")} · ${u.email || u.name || idx}`}
                        />
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          disabled={roleLocked}
                          title={
                            roleLocked ? t("settings.protectedMemberHint") : t("common.delete")
                          }
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteUser(u)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Matriz Visual de Permissões CRUD estilo Vercel */}
        <div class="section-divider stack" style={{ gap: "14px" }}>
          <div class="row-between">
            <div>
              <div class="kicker">RBAC MATRIX · C R U D</div>
              <h3 class="card-title" style={{ margin: "4px 0 2px" }}>
                {t("rbac.matrixTitle")}
              </h3>
              <p class="muted" style={{ margin: 0, fontSize: "12.5px" }}>
                {t("rbac.matrixSubtitle")}
              </p>
            </div>
            <span class="muted mono" style={{ fontSize: "11.5px" }}>
              C={t("rbac.actionCreate")} · R={t("rbac.actionRead")} · U={t("rbac.actionUpdate")} · D={t("rbac.actionDelete")}
            </span>
          </div>

          <div class="grid-4">
            {matrixRoles.map((r) => (
              <div
                key={r.role}
                class={`rbac-role-card${r.role === currentRole ? " current" : ""}`}
              >
                <div class="row-between" style={{ marginBottom: "4px" }}>
                  <strong style={{ fontSize: "13px" }}>{t(roleLabelKey(r.role))}</strong>
                  <span class="mono muted" style={{ fontSize: "10.5px" }}>
                    {r.role}
                  </span>
                </div>
                <div class="muted" style={{ fontSize: "12px", lineHeight: 1.4 }}>
                  {r.description}
                </div>
              </div>
            ))}
          </div>

          <div class="table-wrap">
            <table class="table rbac-matrix-table">
              <thead>
                <tr>
                  <th>{t("rbac.resourceColumn")}</th>
                  {matrixRoles.map((r) => (
                    <th key={r.role}>
                      {t(roleLabelKey(r.role))}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rbacMatrix.resources.map((res) => (
                  <tr key={res.resource}>
                    <td style={{ fontWeight: 600 }}>
                      {getResourceLabel(res.resource, res.label)}
                    </td>
                    {matrixRoles.map((r) => {
                      const flags = res.permissions[r.role] || {
                        create: false,
                        read: false,
                        update: false,
                        delete: false,
                      };
                      return (
                        <td key={r.role}>
                          <CrudChips flags={flags} />
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* 06. API Tokens */}
      <div class="card stack">
        <div>
          <div class="kicker">06 · BEARER TOKENS</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("settings.tokensTitle")}
          </h2>
        </div>
        {newTokenPlain && (
          <div class="notice notice-ok stack">
            <div>{t("settings.tokenCreatedWarning")}</div>
            <div class="row">
              <code class="mono" style={{ fontWeight: 700, wordBreak: "break-all" }}>
                {newTokenPlain}
              </code>
              <button type="button" class="btn btn-sm" onClick={() => void copyText(newTokenPlain)}>
                <Icon name="copy" size={13} />
                <span>{t("common.copy")}</span>
              </button>
            </div>
          </div>
        )}

        <form class="row" onSubmit={handleAddToken}>
          <input
            class="input"
            style={{ flex: "1.4 1 180px" }}
            required
            placeholder={t("common.name")}
            value={tokName}
            onInput={(e) => setTokName((e.target as HTMLInputElement).value)}
          />
          <div style={{ flex: "1 1 180px", minWidth: "160px" }}>
            <SelectMenu
              value={tokScope}
              options={scopeOptions}
              onChange={setTokScope}
              ariaLabel={t("settings.tokenScope")}
            />
          </div>
          <button type="submit" class="btn btn-primary btn-sm">
            <Icon name="plus" size={14} />
            <span>{t("settings.addToken")}</span>
          </button>
        </form>

        {tokens.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("settings.noTokens")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {tokens.map((tok) => (
                  <tr key={tok.id}>
                    <td style={{ fontWeight: 650 }}>{tok.name}</td>
                    <td>
                      <span class="badge mono">{tok.scope}</span>
                    </td>
                    <td class="mono muted">{tok.prefix ? `${tok.prefix}...` : "-"}</td>
                    <td style={{ textAlign: "right" }}>
                      <button
                        type="button"
                        class="btn btn-ghost btn-icon btn-sm"
                        aria-label={t("common.delete")}
                        onClick={() => void handleDeleteToken(tok.id)}
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 07. Docker Cleanup & Audit Log */}
      <div class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">07 · DOCKER PRUNE</div>
            <h2 class="card-title" style={{ marginBottom: "4px" }}>
              {t("settings.cleanupTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("settings.cleanupDesc")}
            </p>
          </div>
          <div class="row">
            <button type="button" class="btn btn-sm" onClick={() => void handleCleanup(false)}>
              {t("settings.cleanupRun")}
            </button>
            <button type="button" class="btn btn-danger btn-sm" onClick={() => void handleCleanup(true)}>
              {t("settings.cleanupForce")}
            </button>
          </div>
        </div>
        {cleanupOut && <pre class="terminal-surface" style={{ height: "130px", margin: 0 }}>{cleanupOut}</pre>}
      </div>

      <div class="card stack">
        <div>
          <div class="kicker">SECURITY LOG</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("settings.auditTitle")}
          </h2>
        </div>
        {audit.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("settings.noAudit")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {audit.slice(0, 30).map((item) => (
                  <tr key={item.id}>
                    <td class="mono tabular-nums muted" style={{ fontSize: "12px" }}>
                      {item.created_at}
                    </td>
                    <td>{item.actor || "-"}</td>
                    <td class="mono" style={{ fontWeight: 600 }}>
                      {item.action}
                    </td>
                    <td class="mono muted">
                      {[item.target, item.detail].filter(Boolean).join(" · ") || "-"}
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
