import { useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import { ApiHttpError, apiJson, setStoredToken } from "../api";
import { Icon } from "../components/Icon";
import { BrandLogo } from "../components/BrandLogo";
import { LangCompactSelect } from "../components/LangSelector";
import type { ThemeMode } from "../components/Layout";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { toggleThemeCircular } from "../lib/themeTransition";
import type { LoginResponse, UserInfo } from "../types";

interface LoginPageProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onSuccess: (user: UserInfo | null) => void;
  initialNotice?: string | null;
}

export function LoginPage({
  theme,
  onToggleTheme,
  onSuccess,
  initialNotice,
}: LoginPageProps): JSX.Element {
  const { t } = useI18n();
  const themeBtnRef = useRef<HTMLButtonElement>(null);
  const [mode, setMode] = useState<"email" | "token">("email");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [needsTotp, setNeedsTotp] = useState(false);
  const [token, setToken] = useState("");
  const [remember, setRemember] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(initialNotice || null);

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const body =
        mode === "token"
          ? { token: token.trim() }
          : {
              email: email.trim(),
              password,
              ...(totpCode.trim() ? { totp_code: totpCode.trim() } : {}),
            };
      const res = await apiJson<LoginResponse>("POST", "/api/auth/login", body, {
        skipAuthRedirect: true,
      });
      if (!res?.token) {
        setError(t("auth.invalidCredentials"));
        return;
      }
      setStoredToken(res.token, remember);
      onSuccess(res.user ?? null);
    } catch (err) {
      if (err instanceof ApiHttpError) {
        const p = err.payload;
        const asksTotp =
          Boolean(p?.totp_required) ||
          err.message.toLowerCase().includes("totp") ||
          err.message.toLowerCase().includes("2fa");
        if (asksTotp) {
          setNeedsTotp(true);
        }
        setError(err.message || t("auth.invalidCredentials"));
      } else {
        setError(t("auth.invalidCredentials"));
      }
    } finally {
      setLoading(false);
    }
  };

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
          <h2 class="serif-title" style={{ margin: "0 0 18px", fontSize: "23px", lineHeight: 1.15 }}>
            {t("auth.title")}
          </h2>

          <div class="auth-mode-switch" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "email"}
              class={`auth-mode-btn${mode === "email" ? " active" : ""}`}
              onClick={() => {
                setMode("email");
                setError(null);
              }}
            >
              {t("auth.modeEmail")}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "token"}
              class={`auth-mode-btn${mode === "token" ? " active" : ""}`}
              onClick={() => {
                setMode("token");
                setError(null);
              }}
            >
              {t("auth.modeToken")}
            </button>
          </div>

          {error && (
            <div class="notice notice-err" style={{ marginBottom: "14px" }}>
              {error}
            </div>
          )}

          <form class="stack" onSubmit={handleSubmit}>
            {mode === "email" ? (
              <>
                <div class="field">
                  <label class="field-label" for="auth-email">
                    {t("auth.email")}
                  </label>
                  <input
                    id="auth-email"
                    class="input"
                    type="email"
                    required
                    autocomplete="email"
                    placeholder={t("auth.emailPlaceholder")}
                    value={email}
                    onInput={(e) => setEmail((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="auth-pass">
                    {t("auth.password")}
                  </label>
                  <input
                    id="auth-pass"
                    class="input"
                    type="password"
                    required
                    autocomplete="current-password"
                    placeholder={t("auth.passwordPlaceholder")}
                    value={password}
                    onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
                  />
                </div>
                {(needsTotp || totpCode.length > 0) && (
                  <div class="field">
                    <label class="field-label" for="auth-totp">
                      {t("auth.totpCode")}
                    </label>
                    <input
                      id="auth-totp"
                      class="input mono"
                      type="text"
                      inputMode="numeric"
                      maxLength={8}
                      autoFocus={needsTotp}
                      placeholder={t("auth.totpPlaceholder")}
                      value={totpCode}
                      onInput={(e) => setTotpCode((e.target as HTMLInputElement).value)}
                    />
                    <span class="field-hint">{t("auth.totpHint")}</span>
                  </div>
                )}
              </>
            ) : (
              <div class="field">
                <label class="field-label" for="auth-token">
                  {t("auth.tokenLabel")}
                </label>
                <input
                  id="auth-token"
                  class="input mono"
                  type="password"
                  required
                  placeholder={t("auth.tokenPlaceholder")}
                  value={token}
                  onInput={(e) => setToken((e.target as HTMLInputElement).value)}
                />
              </div>
            )}

            <Toggle
              id="auth-remember"
              checked={remember}
              onChange={setRemember}
              label={t("auth.rememberSession")}
            />

            <button
              type="submit"
              class="btn btn-primary"
              disabled={loading}
              style={{ width: "100%", height: "44px", borderRadius: "14px" }}
            >
              {loading ? t("auth.signingIn") : t("auth.signIn")}
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
