import { useState } from "preact/hooks";
import type { JSX } from "preact";
import { ApiHttpError, apiJson, setStoredToken } from "../api";
import { Icon } from "../components/Icon";
import { LangCompactSelect } from "../components/LangSelector";
import type { ThemeMode } from "../components/Layout";
import { useI18n } from "../i18n";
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
      <svg class="auth-bg-svg" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
        <defs>
          <radialGradient id="caisGlow" cx="25%" cy="20%" r="60%">
            <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.22" />
            <stop offset="100%" stop-color="#3b82f6" stop-opacity="0" />
          </radialGradient>
        </defs>
        <rect width="1440" height="900" fill="url(#caisGlow)" />
        <g fill="none" stroke="currentColor" stroke-opacity="0.08" stroke-width="1.2">
          <path d="M-80 680 C 240 540, 480 760, 820 620 S 1220 480, 1520 610" />
          <path d="M-80 730 C 260 590, 500 810, 840 670 S 1240 530, 1520 660" />
          <path d="M-80 780 C 280 640, 520 860, 860 720 S 1260 580, 1520 710" />
          <path d="M-80 220 C 310 120, 620 290, 980 150 S 1320 90, 1520 190" />
        </g>
      </svg>

      <section class="auth-hero">
        <div class="brand-mark">
          <span class="brand-icon">C</span>
          <span>Cais</span>
        </div>

        <div>
          <h1 class="auth-headline">{t("auth.tagline")}</h1>
          <p class="auth-sub">{t("auth.subtitle")}</p>
          <div class="auth-features">
            <div class="auth-feature-item">
              <Icon name="check" size={16} />
              <span>{t("auth.featZeroDowntime")}</span>
            </div>
            <div class="auth-feature-item">
              <Icon name="lock" size={16} />
              <span>{t("auth.featTls")}</span>
            </div>
            <div class="auth-feature-item">
              <Icon name="apps" size={16} />
              <span>{t("auth.featSingleBinary")}</span>
            </div>
          </div>
        </div>

        <div class="muted mono" style={{ fontSize: "12px" }}>
          Cais PaaS
        </div>
      </section>

      <section class="auth-card-col">
        <div
          style={{
            position: "absolute",
            top: "18px",
            right: "20px",
            display: "flex",
            gap: "8px",
            alignItems: "center",
          }}
        >
          <LangCompactSelect persistBackend={false} />
          <button
            type="button"
            class="btn btn-ghost btn-icon btn-sm"
            onClick={onToggleTheme}
            aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
          </button>
        </div>

        <div class="auth-card">
          <h2 style={{ margin: "0 0 16px", fontSize: "19px", fontWeight: 700 }}>{t("auth.title")}</h2>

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

            <label class="checkbox-row">
              <input
                type="checkbox"
                checked={remember}
                onChange={(e) => setRemember((e.target as HTMLInputElement).checked)}
              />
              <span>{t("auth.rememberSession")}</span>
            </label>

            <button type="submit" class="btn btn-primary" disabled={loading} style={{ width: "100%" }}>
              {loading ? t("auth.signingIn") : t("auth.signIn")}
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
