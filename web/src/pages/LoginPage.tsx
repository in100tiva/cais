import { useEffect, useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import { ApiHttpError, apiFetch, apiJson, setStoredToken } from "../api";
import { BrandLogo } from "../components/BrandLogo";
import { GitHubIcon, GoogleIcon, Icon } from "../components/Icon";
import { LangCompactSelect } from "../components/LangSelector";
import type { ThemeMode } from "../components/Layout";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { toggleThemeCircular } from "../lib/themeTransition";
import type {
  AuthProvidersResponse,
  LoginResponse,
  MfaChallengeState,
  TwoFactorCompleteResponse,
  UserInfo,
} from "../types";

interface LoginPageProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onSuccess: (user: UserInfo | null) => void;
  initialNotice?: string | null;
  authError?: string | null;
  mfaChallenge?: MfaChallengeState | null;
  onClearMfaChallenge?: () => void;
}

export function LoginPage({
  theme,
  onToggleTheme,
  onSuccess,
  initialNotice,
  authError,
  mfaChallenge,
  onClearMfaChallenge,
}: LoginPageProps): JSX.Element {
  const { t } = useI18n();
  const themeBtnRef = useRef<HTMLButtonElement>(null);

  const [providers, setProviders] = useState<AuthProvidersResponse>({
    github: false,
    google: false,
    has_users: true,
  });
  const [providersLoaded, setProvidersLoaded] = useState(false);

  const [tokenOpen, setTokenOpen] = useState(false);
  const [token, setToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [remember, setRemember] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(initialNotice || null);

  useEffect(() => {
    if (initialNotice) {
      setError(initialNotice);
    }
  }, [initialNotice]);

  useEffect(() => {
    apiFetch<AuthProvidersResponse>("/api/auth/providers", { skipAuthRedirect: true })
      .then((res) => {
        if (res) {
          setProviders({
            github: Boolean(res.github),
            google: Boolean(res.google),
            has_users: res.has_users ?? true,
          });
        }
      })
      .catch(() => {
        // Mantém fallback seguro com accordion de token disponível
      })
      .finally(() => setProvidersLoaded(true));
  }, []);

  const mappedAuthError = (() => {
    if (!authError) return null;
    if (authError === "not_invited") return t("auth.errNotInvited");
    if (authError === "unverified_email") return t("auth.errUnverifiedEmail");
    if (authError === "oauth_denied") return t("auth.errOAuthDenied");
    if (authError === "oauth_failed") return t("auth.errOAuthFailed");
    return t("auth.errGeneric", { code: authError });
  })();

  const visibleError = error || mappedAuthError;

  const startOAuth = (provider: "github" | "google") => {
    window.location.assign(`/api/auth/oauth/${provider}/start`);
  };

  const handleTokenSubmit = async (e: Event) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiJson<LoginResponse>(
        "POST",
        "/api/auth/login",
        { token: token.trim() },
        { skipAuthRedirect: true },
      );
      if (!res?.token) {
        setError(t("auth.invalidCredentials"));
        return;
      }
      setStoredToken(res.token, remember);
      onSuccess(res.user ?? null);
    } catch (err) {
      if (err instanceof ApiHttpError) {
        setError(err.message || t("auth.invalidCredentials"));
      } else {
        setError(t("auth.invalidCredentials"));
      }
    } finally {
      setLoading(false);
    }
  };

  const handleMfaSubmit = async (e: Event) => {
    e.preventDefault();
    if (!mfaChallenge) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiJson<TwoFactorCompleteResponse>(
        "POST",
        "/api/auth/2fa/complete",
        {
          challenge: mfaChallenge.challenge,
          code: mfaCode.trim(),
        },
        { skipAuthRedirect: true },
      );
      if (!res?.token) {
        setError(t("auth.invalidMfaCode"));
        return;
      }
      setStoredToken(res.token, remember);
      if (res.used_recovery_code) {
        pushToast("info", t("auth.recoveryCodeUsed"));
      }
      onSuccess(res.user ?? null);
    } catch (err) {
      if (err instanceof ApiHttpError) {
        setError(err.message || t("auth.invalidMfaCode"));
      } else {
        setError(t("auth.invalidMfaCode"));
      }
    } finally {
      setLoading(false);
    }
  };

  const hasAnyOAuth = providers.github || providers.google;

  return (
    <div class="auth-page">
      <section class="auth-hero">
        <svg
          class="auth-bg-svg"
          viewBox="0 0 900 900"
          preserveAspectRatio="xMidYMid slice"
          aria-hidden="true"
        >
          <g fill="none" stroke="currentColor" stroke-opacity="0.24" stroke-width="1">
            <circle cx="140" cy="170" r="190" />
            <circle cx="760" cy="760" r="270" />
            <path d="M-80 680 C 160 560, 420 740, 960 520" />
            <path d="M-80 735 C 190 615, 450 795, 960 575" />
          </g>
        </svg>

        <div class="brand-mark" style={{ position: "relative", zIndex: 1 }}>
          <BrandLogo size={36} class="brand-icon" />
          <span>Cais</span>
        </div>

        <div style={{ position: "relative", zIndex: 1 }}>
          <p class="kicker">CAIS · SELF-HOSTED PAAS</p>
          <h1 class="auth-headline serif-title">{t("auth.tagline")}</h1>
          <p class="auth-sub">{t("auth.subtitle")}</p>
          <div class="auth-features timeline">
            <div class="auth-feature-item timeline-item">
              <span>{t("auth.featZeroDowntime")}</span>
            </div>
            <div class="auth-feature-item timeline-item">
              <span>{t("auth.featTls")}</span>
            </div>
            <div class="auth-feature-item timeline-item">
              <span>{t("auth.featSingleBinary")}</span>
            </div>
          </div>
        </div>

        <div class="kicker" style={{ position: "relative", zIndex: 1 }}>
          DOCKER · SQLITE · ACME TLS
        </div>
      </section>

      <section class="auth-sheet">
        <div class="auth-notch" aria-hidden="true" />

        <div class="auth-topbar">
          <LangCompactSelect persistBackend={false} align="end" />
          <button
            ref={themeBtnRef}
            type="button"
            class="btn btn-ghost btn-icon btn-sm"
            onClick={() =>
              toggleThemeCircular({
                origin: themeBtnRef.current?.getBoundingClientRect() ?? null,
                current: theme,
                next: theme === "dark" ? "light" : "dark",
                apply: onToggleTheme,
              })
            }
            title={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
            aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
          </button>
        </div>

        <div class="auth-card">
          <div class="auth-card-brand">
            <BrandLogo size={24} />
            <p class="kicker" style={{ margin: 0 }}>
              Cais PaaS
            </p>
          </div>

          {mfaChallenge ? (
            <>
              <h2 class="serif-title" style={{ margin: "0 0 8px", fontSize: "23px", lineHeight: 1.15 }}>
                {t("auth.mfaTitle")}
              </h2>
              <p class="muted" style={{ margin: "0 0 14px", fontSize: "13px" }}>
                {t("auth.mfaSubtitle")}
              </p>

              {(mfaChallenge.provider || mfaChallenge.email) && (
                <div class="row" style={{ gap: "6px", marginBottom: "14px" }}>
                  {mfaChallenge.provider && (
                    <span class="badge">
                      {mfaChallenge.provider === "github" ? (
                        <GitHubIcon size={12} />
                      ) : (
                        <GoogleIcon size={12} />
                      )}
                      <span>{mfaChallenge.provider === "github" ? "GitHub" : "Google"}</span>
                    </span>
                  )}
                  {mfaChallenge.email && (
                    <span
                      class="badge mono"
                      style={{ maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis" }}
                    >
                      {mfaChallenge.email}
                    </span>
                  )}
                </div>
              )}

              {visibleError && (
                <div class="notice notice-err" style={{ marginBottom: "14px" }}>
                  {visibleError}
                </div>
              )}

              <form class="stack" onSubmit={handleMfaSubmit}>
                <div class="field">
                  <label class="field-label" for="auth-mfa-code">
                    {t("auth.mfaCodeLabel")}
                  </label>
                  <input
                    id="auth-mfa-code"
                    class="input mono tabular-nums"
                    type="text"
                    required
                    autoFocus
                    autoComplete="one-time-code"
                    maxLength={16}
                    placeholder={t("auth.mfaCodePlaceholder")}
                    value={mfaCode}
                    onInput={(e) => setMfaCode((e.target as HTMLInputElement).value)}
                  />
                  <span class="field-hint">{t("auth.mfaCodeHint")}</span>
                </div>

                <Toggle
                  id="auth-remember"
                  checked={remember}
                  onChange={setRemember}
                  label={t("auth.rememberSession")}
                />

                <button
                  type="submit"
                  class="btn btn-primary"
                  disabled={loading || !mfaCode.trim()}
                  style={{ width: "100%", height: "44px", borderRadius: "14px" }}
                >
                  {loading ? t("auth.signingIn") : t("auth.mfaVerifyBtn")}
                </button>

                {onClearMfaChallenge && (
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => {
                      setError(null);
                      setMfaCode("");
                      onClearMfaChallenge();
                    }}
                  >
                    <Icon name="back" size={14} />
                    <span>{t("common.back")}</span>
                  </button>
                )}
              </form>
            </>
          ) : (
            <>
              <h2 class="serif-title" style={{ margin: "0 0 6px", fontSize: "23px", lineHeight: 1.15 }}>
                {t("auth.title")}
              </h2>
              <p class="muted" style={{ margin: "0 0 18px", fontSize: "13px" }}>
                {t("auth.passwordlessSubtitle")}
              </p>

              {visibleError && (
                <div class="notice notice-err" style={{ marginBottom: "14px" }}>
                  {visibleError}
                </div>
              )}

              {!providersLoaded ? (
                <div class="muted mono" style={{ fontSize: "12.5px", padding: "12px 0" }}>
                  {t("common.loading")}
                </div>
              ) : hasAnyOAuth ? (
                <div class="stack" style={{ gap: "10px" }}>
                  {providers.github && (
                    <button
                      type="button"
                      class="btn btn-primary auth-oauth-btn"
                      onClick={() => startOAuth("github")}
                    >
                      <GitHubIcon size={18} />
                      <span>{t("auth.continueGithub")}</span>
                    </button>
                  )}
                  {providers.google && (
                    <button
                      type="button"
                      class="btn auth-oauth-btn"
                      onClick={() => startOAuth("google")}
                    >
                      <GoogleIcon size={18} />
                      <span>{t("auth.continueGoogle")}</span>
                    </button>
                  )}
                </div>
              ) : (
                <div class="notice stack" style={{ gap: "6px" }}>
                  <strong style={{ fontSize: "13.5px" }}>{t("auth.noOAuthTitle")}</strong>
                  <span style={{ fontSize: "12.5px", lineHeight: 1.5 }}>{t("auth.noOAuthDesc")}</span>
                </div>
              )}

              <div class="auth-accordion">
                <button
                  type="button"
                  class="auth-accordion-trigger"
                  aria-expanded={tokenOpen}
                  onClick={() => {
                    setTokenOpen((prev) => !prev);
                    setError(null);
                  }}
                >
                  <span class="row" style={{ gap: "8px" }}>
                    <Icon name="key" size={14} />
                    <span>{t("auth.tokenAccordionBtn")}</span>
                  </span>
                  <Icon name={tokenOpen ? "chevronUp" : "chevronDown"} size={14} />
                </button>

                {tokenOpen && (
                  <form class="stack" style={{ marginTop: "12px" }} onSubmit={handleTokenSubmit}>
                    <div class="field">
                      <label class="field-label" for="auth-token">
                        {t("auth.tokenLabel")}
                      </label>
                      <input
                        id="auth-token"
                        class="input mono"
                        type="password"
                        required
                        autoFocus
                        placeholder={t("auth.tokenPlaceholder")}
                        value={token}
                        onInput={(e) => setToken((e.target as HTMLInputElement).value)}
                      />
                    </div>

                    <Toggle
                      id="auth-remember"
                      checked={remember}
                      onChange={setRemember}
                      label={t("auth.rememberSession")}
                    />

                    <button
                      type="submit"
                      class="btn btn-primary"
                      disabled={loading || !token.trim()}
                      style={{ width: "100%", height: "42px", borderRadius: "13px" }}
                    >
                      {loading ? t("auth.signingIn") : t("auth.signIn")}
                    </button>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
