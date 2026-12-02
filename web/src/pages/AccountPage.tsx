import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson } from "../api";
import { GitHubIcon, GoogleIcon, Icon } from "../components/Icon";
import { QrCodeSvg } from "../components/QrCodeSvg";
import { CrudChips, useResourceLabel } from "../components/RbacChips";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import {
  buildFallbackRbacMatrix,
  normalizeRole,
  roleBadgeTone,
  roleLabelKey,
} from "../lib/rbac";
import type {
  AuthMeResponse,
  RbacCrudFlags,
  RbacMatrixResponse,
  TotpRecoveryRegenerateResponse,
  TotpSetupResponse,
  TotpVerifyResponse,
  UserInfo,
} from "../types";

interface AccountPageProps {
  user: UserInfo | null;
  onUserUpdated: (user: UserInfo) => void;
  onNavigate: (path: string) => void;
}

export function AccountPage({
  user,
  onUserUpdated,
  onNavigate,
}: AccountPageProps): JSX.Element {
  const { t } = useI18n();
  const getResourceLabel = useResourceLabel();

  const [avatarFailed, setAvatarFailed] = useState(false);
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null);
  const [verifyCode, setVerifyCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const [regenOpen, setRegenOpen] = useState(false);
  const [regenCode, setRegenCode] = useState("");
  const [disableOpen, setDisableOpen] = useState(false);
  const [disableCode, setDisableCode] = useState("");
  const [busy, setBusy] = useState(false);

  const [matrix, setMatrix] = useState<RbacMatrixResponse>(buildFallbackRbacMatrix);

  const refreshProfile = useCallback(async () => {
    const [meRes, matRes] = await Promise.allSettled([
      apiFetch<AuthMeResponse>("/api/auth/me", { skipAuthRedirect: true }),
      apiFetch<RbacMatrixResponse>("/api/rbac/matrix", { skipAuthRedirect: true }),
    ]);
    if (meRes.status === "fulfilled" && meRes.value?.authenticated && meRes.value.user) {
      onUserUpdated(meRes.value.user);
    }
    if (matRes.status === "fulfilled" && matRes.value?.resources?.length) {
      setMatrix(matRes.value);
    }
  }, [onUserUpdated]);

  useEffect(() => {
    void refreshProfile();
  }, [refreshProfile]);

  useEffect(() => {
    setAvatarFailed(false);
  }, [user?.avatar_url]);

  const copyText = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      pushToast("success", t("common.copied"));
    } catch {
      pushToast("error", t("common.copyFailed"));
    }
  };

  const handleTotpSetup = async () => {
    setBusy(true);
    try {
      const res = await apiJson<TotpSetupResponse>("POST", "/api/auth/totp/setup");
      setTotpSetup(res);
      setVerifyCode("");
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleTotpVerify = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiJson<TotpVerifyResponse>("POST", "/api/auth/totp/verify", {
        code: verifyCode.trim(),
      });
      const codes = Array.isArray(res?.recovery_codes) ? res.recovery_codes : [];
      setTotpSetup(null);
      setVerifyCode("");
      setRecoveryCodes(codes.length > 0 ? codes : null);
      if (user) {
        onUserUpdated({
          ...user,
          totp_enabled: true,
          recovery_codes_remaining: codes.length || user.recovery_codes_remaining,
        });
      }
      pushToast("success", t("settings.totpSuccess"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRegenerateCodes = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiJson<TotpRecoveryRegenerateResponse>(
        "POST",
        "/api/auth/totp/recovery-codes/regenerate",
        { code: regenCode.trim() },
      );
      const codes = Array.isArray(res?.recovery_codes) ? res.recovery_codes : [];
      setRecoveryCodes(codes);
      setRegenOpen(false);
      setRegenCode("");
      if (user) {
        onUserUpdated({
          ...user,
          recovery_codes_remaining: codes.length,
        });
      }
      pushToast("success", t("account.recoveryRegenerated"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDisableTotp = async (e: Event) => {
    e.preventDefault();
    setBusy(true);
    try {
      await apiJson("POST", "/api/auth/totp/disable", { code: disableCode.trim() });
      setDisableOpen(false);
      setDisableCode("");
      setRecoveryCodes(null);
      if (user) {
        onUserUpdated({
          ...user,
          totp_enabled: false,
          recovery_codes_remaining: 0,
        });
      }
      pushToast("success", t("account.totpDisabledSuccess"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const displayName = user?.name || user?.email || t(roleLabelKey(user?.role));
  const initial = displayName.trim().charAt(0).toUpperCase() || "C";
  const currentRole = normalizeRole(user?.role);
  const roleMeta = matrix.roles.find((r) => r.role === currentRole);
  const providers = Array.isArray(user?.providers) ? user.providers : [];
  const remainingCodes = user?.recovery_codes_remaining ?? 0;

  const flagsForResource = (resource: string, fallback: RbacCrudFlags): RbacCrudFlags => {
    if (user?.permissions && Array.isArray(user.permissions[resource])) {
      const list = user.permissions[resource];
      return {
        create: list.includes("create"),
        read: list.includes("read"),
        update: list.includes("update"),
        delete: list.includes("delete"),
      };
    }
    return fallback;
  };

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <p class="kicker">ACCOUNT · 2FA · PERMISSIONS</p>
          <h1 class="page-title serif-title">{t("account.title")}</h1>
          <p class="page-subtitle">{t("account.subtitle")}</p>
        </div>
        <div class="header-actions">
          <button type="button" class="btn btn-sm" onClick={() => onNavigate("/")}>
            <Icon name="back" size={14} />
            <span>{t("nav.dashboard")}</span>
          </button>
        </div>
      </div>

      {/* Identidade e cargo atual */}
      <section class="card">
        <div class="row-between" style={{ alignItems: "flex-start" }}>
          <div class="row" style={{ gap: "16px", alignItems: "center" }}>
            {user?.avatar_url && !avatarFailed ? (
              <img
                src={user.avatar_url}
                alt={displayName}
                class="account-avatar-img"
                onError={() => setAvatarFailed(true)}
              />
            ) : (
              <div class="account-avatar-fallback" aria-hidden="true">
                {initial}
              </div>
            )}
            <div class="stack" style={{ gap: "4px" }}>
              <div class="row" style={{ gap: "8px" }}>
                <h2 class="card-title serif-title" style={{ margin: 0, fontSize: "20px" }}>
                  {displayName}
                </h2>
                <StatusBadge
                  tone={roleBadgeTone(user?.role)}
                  label={t(roleLabelKey(user?.role))}
                />
                {!user?.is_legacy_token && (
                  <StatusBadge
                    tone={user?.status === "invited" ? "warn" : "ok"}
                    label={
                      user?.status === "invited"
                        ? t("settings.statusInvited")
                        : t("settings.statusActive")
                    }
                  />
                )}
              </div>
              <div class="muted mono" style={{ fontSize: "13px" }}>
                {user?.email || (user?.is_legacy_token ? t("account.legacyTokenActor") : "-")}
              </div>
              <div class="row" style={{ gap: "6px", marginTop: "4px" }}>
                {user?.is_legacy_token ? (
                  <span class="badge mono">
                    <Icon name="key" size={12} />
                    <span>{t("account.legacyTokenBadge")}</span>
                  </span>
                ) : providers.length > 0 ? (
                  providers.map((p) => (
                    <span key={p} class="badge">
                      {p === "github" ? <GitHubIcon size={12} /> : <GoogleIcon size={12} />}
                      <span>{p === "github" ? "GitHub" : "Google"}</span>
                    </span>
                  ))
                ) : (
                  <span class="badge">{t("account.noLinkedProviders")}</span>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* App Autenticador (2FA) */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">TOTP · RECOVERY CODES</div>
            <h2 class="card-title" style={{ margin: "4px 0 2px" }}>
              {t("settings.totpCardTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {t("account.totpDesc")}
            </p>
          </div>
          {!user?.is_legacy_token && (
            <StatusBadge
              tone={user?.totp_enabled ? "ok" : "neutral"}
              label={
                user?.totp_enabled ? t("settings.totpEnabled") : t("settings.totpDisabled")
              }
            />
          )}
        </div>

        {user?.is_legacy_token ? (
          <div class="notice">{t("account.legacyTokenNotice")}</div>
        ) : (
          <>
            {recoveryCodes && recoveryCodes.length > 0 && (
              <div class="notice notice-warn stack" style={{ gap: "12px" }}>
                <div class="row-between">
                  <div>
                    <strong style={{ fontSize: "14px" }}>{t("account.recoveryCodesTitle")}</strong>
                    <p style={{ margin: "4px 0 0", fontSize: "12.5px" }}>
                      {t("account.recoveryCodesWarning")}
                    </p>
                  </div>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => void copyText(recoveryCodes.join("\n"))}
                  >
                    <Icon name="copy" size={13} />
                    <span>{t("account.copyCodes")}</span>
                  </button>
                </div>
                <div class="recovery-grid">
                  {recoveryCodes.map((code) => (
                    <code key={code} class="recovery-code-item mono">
                      {code}
                    </code>
                  ))}
                </div>
                <div class="row" style={{ justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    onClick={() => setRecoveryCodes(null)}
                  >
                    <Icon name="check" size={14} />
                    <span>{t("account.recoveryAcknowledge")}</span>
                  </button>
                </div>
              </div>
            )}

            {!user?.totp_enabled ? (
              !totpSetup ? (
                <div>
                  <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => void handleTotpSetup()}
                  >
                    <Icon name="qr" size={14} />
                    <span>{t("account.setupAuthenticatorBtn")}</span>
                  </button>
                </div>
              ) : (
                <div class="account-totp-grid">
                  <div class="qr-frame">
                    <QrCodeSvg value={totpSetup.otpauth_uri} size={184} label={t("account.qrAlt")} />
                    <span class="muted mono" style={{ fontSize: "11px" }}>
                      {t("account.scanQrHint")}
                    </span>
                  </div>

                  <form class="stack" style={{ minWidth: 0 }} onSubmit={handleTotpVerify}>
                    <div class="field">
                      <label class="field-label">{t("settings.totpSecret")}</label>
                      <div class="row">
                        <code class="mono secret-pill">{totpSetup.secret}</code>
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => void copyText(totpSetup.secret)}
                        >
                          <Icon name="copy" size={13} />
                          <span>{t("common.copy")}</span>
                        </button>
                      </div>
                    </div>

                    <div class="field">
                      <label class="field-label">{t("settings.totpUri")}</label>
                      <div class="row">
                        <input
                          class="input mono"
                          style={{ flex: 1, minWidth: 0 }}
                          readOnly
                          value={totpSetup.otpauth_uri}
                        />
                        <a href={totpSetup.otpauth_uri} class="btn btn-sm">
                          <Icon name="external" size={13} />
                          <span>{t("account.openOtpUri")}</span>
                        </a>
                      </div>
                    </div>

                    <div class="field">
                      <label class="field-label" for="account-totp-verify">
                        {t("settings.totpVerifyCode")}
                      </label>
                      <div class="row">
                        <input
                          id="account-totp-verify"
                          class="input mono tabular-nums"
                          style={{ flex: 1, maxWidth: "220px" }}
                          required
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          maxLength={8}
                          placeholder="000000"
                          value={verifyCode}
                          onInput={(e) => setVerifyCode((e.target as HTMLInputElement).value)}
                        />
                        <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>
                          {t("settings.totpVerifyBtn")}
                        </button>
                        <button
                          type="button"
                          class="btn btn-ghost btn-sm"
                          disabled={busy}
                          onClick={() => setTotpSetup(null)}
                        >
                          {t("common.cancel")}
                        </button>
                      </div>
                    </div>
                  </form>
                </div>
              )
            ) : (
              <div class="stack" style={{ gap: "14px" }}>
                <div class="row-between">
                  <div class="row" style={{ gap: "8px" }}>
                    <span class={`badge mono${remainingCodes <= 2 ? " badge-warn" : ""}`}>
                      {t("account.recoveryRemaining", { count: remainingCodes })}
                    </span>
                  </div>
                  <div class="row" style={{ gap: "8px" }}>
                    <button
                      type="button"
                      class="btn btn-sm"
                      onClick={() => {
                        setRegenOpen((v) => !v);
                        setDisableOpen(false);
                      }}
                    >
                      <Icon name="refresh" size={13} />
                      <span>{t("account.regenerateCodesBtn")}</span>
                    </button>
                    <button
                      type="button"
                      class="btn btn-danger btn-sm"
                      onClick={() => {
                        setDisableOpen((v) => !v);
                        setRegenOpen(false);
                      }}
                    >
                      <Icon name="lock" size={13} />
                      <span>{t("account.disable2faBtn")}</span>
                    </button>
                  </div>
                </div>

                {regenOpen && (
                  <form class="notice stack" style={{ gap: "10px" }} onSubmit={handleRegenerateCodes}>
                    <div class="field-label">{t("account.regenerateConfirmPrompt")}</div>
                    <div class="row">
                      <input
                        class="input mono tabular-nums"
                        style={{ maxWidth: "220px" }}
                        required
                        inputMode="numeric"
                        maxLength={8}
                        placeholder="000000"
                        value={regenCode}
                        onInput={(e) => setRegenCode((e.target as HTMLInputElement).value)}
                      />
                      <button type="submit" class="btn btn-primary btn-sm" disabled={busy}>
                        {t("common.confirm")}
                      </button>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onClick={() => setRegenOpen(false)}
                      >
                        {t("common.cancel")}
                      </button>
                    </div>
                  </form>
                )}

                {disableOpen && (
                  <form
                    class="notice notice-err stack"
                    style={{ gap: "10px" }}
                    onSubmit={handleDisableTotp}
                  >
                    <div class="field-label" style={{ color: "var(--err)" }}>
                      {t("account.disable2faPrompt")}
                    </div>
                    <div class="row">
                      <input
                        class="input mono"
                        style={{ maxWidth: "240px" }}
                        required
                        maxLength={16}
                        placeholder={t("auth.mfaCodePlaceholder")}
                        value={disableCode}
                        onInput={(e) => setDisableCode((e.target as HTMLInputElement).value)}
                      />
                      <button type="submit" class="btn btn-danger btn-sm" disabled={busy}>
                        {t("account.disable2faBtn")}
                      </button>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onClick={() => setDisableOpen(false)}
                      >
                        {t("common.cancel")}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            )}
          </>
        )}
      </section>

      {/* Resumo visual das permissões do cargo atual */}
      <section class="card stack">
        <div class="row-between">
          <div>
            <div class="kicker">RBAC · {currentRole.toUpperCase()}</div>
            <h2 class="card-title" style={{ margin: "4px 0 2px" }}>
              {t("account.permissionsTitle")}
            </h2>
            <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
              {roleMeta?.description || t("account.permissionsSubtitle")}
            </p>
          </div>
          <div class="row" style={{ gap: "10px", fontSize: "11.5px" }}>
            <span class="muted mono">
              C={t("rbac.actionCreate")} · R={t("rbac.actionRead")} · U={t("rbac.actionUpdate")} · D={t("rbac.actionDelete")}
            </span>
          </div>
        </div>

        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>{t("rbac.resourceColumn")}</th>
                <th>{t("rbac.permissionsColumn")}</th>
              </tr>
            </thead>
            <tbody>
              {matrix.resources.map((res) => {
                const baseFlags = res.permissions[currentRole] || {
                  create: false,
                  read: false,
                  update: false,
                  delete: false,
                };
                const effective = flagsForResource(res.resource, baseFlags);
                return (
                  <tr key={res.resource}>
                    <td style={{ fontWeight: 600 }}>
                      {getResourceLabel(res.resource, res.label)}
                    </td>
                    <td>
                      <CrudChips flags={effective} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
