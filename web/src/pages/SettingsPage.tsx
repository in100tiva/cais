import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { LangCardsSelector } from "../components/LangSelector";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { applyBackendLocale, useI18n } from "../i18n";
import type {
  ApiTokenItem,
  AuditLogItem,
  CleanupReport,
  Registry,
  SettingsData,
  TotpSetupResponse,
  UserInfo,
} from "../types";

export function SettingsPage({
  currentUser,
  onUserUpdated,
}: {
  currentUser: UserInfo | null;
  onUserUpdated: (user: UserInfo) => void;
}): JSX.Element {
  const { t } = useI18n();
  const [settings, setSettings] = useState<SettingsData>({
    hook_domain: null,
    hook_url: null,
    trusted_proxies: null,
  });
  const [hookDomain, setHookDomain] = useState("");
  const [trustedProxies, setTrustedProxies] = useState("");
  const [cfTeamDomain, setCfTeamDomain] = useState("");
  const [cfAud, setCfAud] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);

  const [registries, setRegistries] = useState<Registry[]>([]);
  const [regName, setRegName] = useState("");
  const [regUrl, setRegUrl] = useState("");
  const [regUser, setRegUser] = useState("");
  const [regPass, setRegPass] = useState("");

  const [users, setUsers] = useState<UserInfo[]>([]);
  const [userName, setUserName] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [userRole, setUserRole] = useState("member");
  const [userPass, setUserPass] = useState("");

  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [totpCode, setTotpCode] = useState("");

  const [tokens, setTokens] = useState<ApiTokenItem[]>([]);
  const [tokName, setTokName] = useState("");
  const [tokScope, setTokScope] = useState("deploy");
  const [newTokenPlain, setNewTokenPlain] = useState<string | null>(null);

  const [audit, setAudit] = useState<AuditLogItem[]>([]);
  const [cleanupOut, setCleanupOut] = useState<string | null>(null);

  const load = useCallback(async () => {
    const [sRes, rRes, uRes, tRes, aRes] = await Promise.allSettled([
      apiFetch<SettingsData>("/api/settings"),
      apiFetch<unknown>("/api/registries"),
      apiFetch<unknown>("/api/users"),
      apiFetch<unknown>("/api/tokens"),
      apiFetch<unknown>("/api/audit"),
    ]);
    if (sRes.status === "fulfilled") {
      setSettings(sRes.value);
      setHookDomain(sRes.value.hook_domain || "");
      setTrustedProxies(sRes.value.trusted_proxies || "");
      setCfTeamDomain(sRes.value.cf_access_team_domain || "");
      setCfAud(sRes.value.cf_access_aud || "");
      if (sRes.value.language) applyBackendLocale(sRes.value.language);
    }
    if (rRes.status === "fulfilled") setRegistries(extractArray<Registry>(rRes.value, ["registries"]));
    if (uRes.status === "fulfilled") setUsers(extractArray<UserInfo>(uRes.value, ["users"]));
    if (tRes.status === "fulfilled") setTokens(extractArray<ApiTokenItem>(tRes.value, ["tokens"]));
    if (aRes.status === "fulfilled") setAudit(extractArray<AuditLogItem>(aRes.value, ["audit", "logs"]));
  }, []);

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

  const handleSaveInstance = async (e: Event) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const updated = await apiJson<SettingsData>("PUT", "/api/settings", {
        hook_domain: hookDomain.trim() || null,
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
        password: userPass,
      });
      pushToast("success", t("common.created"));
      setUserName("");
      setUserEmail("");
      setUserPass("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleTotpSetup = async () => {
    try {
      const res = await apiJson<TotpSetupResponse>("POST", "/api/auth/totp/setup");
      setTotpSetup(res);
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleTotpVerify = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/auth/totp/verify", { code: totpCode.trim() });
      pushToast("success", t("settings.totpSuccess"));
      setTotpSetup(null);
      setTotpCode("");
      if (currentUser) {
        onUserUpdated({ ...currentUser, totp_enabled: true });
      }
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

  const roleOptions: SelectOption[] = [
    { value: "owner", label: t("settings.roleOwner") },
    { value: "admin", label: t("settings.roleAdmin") },
    { value: "member", label: t("settings.roleMember") },
  ];

  const scopeOptions: SelectOption[] = [
    { value: "read", label: t("settings.scopeRead") },
    { value: "deploy", label: t("settings.scopeDeploy") },
    { value: "write", label: t("settings.scopeWrite") },
    { value: "admin", label: t("settings.scopeAdmin") },
  ];

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <div class="kicker">INSTANCE · RBAC · 2FA · AUDIT</div>
          <h1 class="page-title serif-title">{t("settings.title")}</h1>
          <p class="page-subtitle">{t("settings.subtitle")}</p>
        </div>
      </div>

      {/* Idioma */}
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

      {/* Instância & Proxy */}
      <div class="card stack">
        <div>
          <div class="kicker">02 · PROXY & ZERO TRUST</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("settings.instanceTitle")}
          </h2>
        </div>
        <form class="stack" onSubmit={handleSaveInstance}>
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

      {/* Registries Privados */}
      <div class="card stack">
        <div>
          <div class="kicker">03 · OCI REGISTRIES</div>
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

      {/* Usuários & 2FA */}
      <div class="grid-2">
        <div class="card stack">
          <div>
            <div class="kicker">04 · USERS & RBAC</div>
            <h2 class="card-title" style={{ marginBottom: 0 }}>
              {t("settings.usersTitle")}
            </h2>
          </div>
          <form class="stack" onSubmit={handleAddUser}>
            <div class="grid-2">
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
              <input
                class="input"
                type="password"
                required
                placeholder={t("settings.userPassword")}
                value={userPass}
                onInput={(e) => setUserPass((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="row" style={{ justifyContent: "flex-end" }}>
              <button type="submit" class="btn btn-primary btn-sm">
                <Icon name="plus" size={14} />
                <span>{t("settings.addUser")}</span>
              </button>
            </div>
          </form>

          {users.length === 0 ? (
            <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
              {t("settings.noUsers")}
            </p>
          ) : (
            <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
              <table class="table">
                <tbody>
                  {users.map((u, idx) => (
                    <tr key={u.id ?? idx}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{u.name || u.email}</div>
                        {u.email && (
                          <div class="muted" style={{ fontSize: "12px" }}>
                            {u.email}
                          </div>
                        )}
                      </td>
                      <td>
                        <span class="badge">{u.role || "member"}</span>
                      </td>
                      <td>
                        <StatusBadge
                          tone={u.totp_enabled ? "ok" : "neutral"}
                          label={u.totp_enabled ? "2FA" : "-"}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div class="card stack">
          <div class="row-between">
            <div>
              <div class="kicker">TOTP · 2FA</div>
              <h2 class="card-title" style={{ margin: 0 }}>
                {t("settings.totpCardTitle")}
              </h2>
            </div>
            <StatusBadge
              tone={currentUser?.totp_enabled ? "ok" : "neutral"}
              label={currentUser?.totp_enabled ? t("settings.totpEnabled") : t("settings.totpDisabled")}
            />
          </div>

          {!totpSetup ? (
            <div>
              <button type="button" class="btn btn-sm" onClick={() => void handleTotpSetup()}>
                <Icon name="lock" size={14} />
                <span>{t("settings.totpSetup")}</span>
              </button>
            </div>
          ) : (
            <form class="stack" onSubmit={handleTotpVerify}>
              <div class="field">
                <label class="field-label">{t("settings.totpSecret")}</label>
                <div class="row">
                  <code class="mono" style={{ fontSize: "13px" }}>
                    {totpSetup.secret}
                  </code>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => void copyText(totpSetup.secret)}
                  >
                    <Icon name="copy" size={13} />
                  </button>
                </div>
              </div>
              <div class="field">
                <label class="field-label">{t("settings.totpUri")}</label>
                <input class="input mono" readOnly value={totpSetup.otpauth_uri} />
              </div>
              <div class="row">
                <input
                  class="input mono tabular-nums"
                  style={{ flex: 1 }}
                  required
                  maxLength={8}
                  placeholder={t("settings.totpVerifyCode")}
                  value={totpCode}
                  onInput={(e) => setTotpCode((e.target as HTMLInputElement).value)}
                />
                <button type="submit" class="btn btn-primary btn-sm">
                  {t("settings.totpVerifyBtn")}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>

      {/* API Tokens */}
      <div class="card stack">
        <div>
          <div class="kicker">05 · BEARER TOKENS</div>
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

      {/* Docker Cleanup & Audit Log */}
      <div class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">06 · DOCKER PRUNE</div>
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
