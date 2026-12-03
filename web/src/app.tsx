import type { JSX } from "preact";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { apiFetch, apiJson, clearStoredToken, onUnauthorized, setStoredToken } from "./api";
import { Layout, type ThemeMode } from "./components/Layout";
import { ToastContainer } from "./components/Toast";
import { applyBackendLocale, useI18n } from "./i18n";
import { canAccessSettings } from "./lib/rbac";
import { AccountPage } from "./pages/AccountPage";
import { AlertsPage } from "./pages/AlertsPage";
import { AppDetailPage } from "./pages/AppDetailPage";
import { AppsPage } from "./pages/AppsPage";
import { BackupsPage } from "./pages/BackupsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DatabasesPage } from "./pages/DatabasesPage";
import { IntegrationsPage } from "./pages/IntegrationsPage";
import { LoginPage } from "./pages/LoginPage";
import { NewImportPage } from "./pages/NewImportPage";
import { NewManualPage } from "./pages/NewManualPage";
import { NewProjectPage } from "./pages/NewProjectPage";
import { SettingsPage } from "./pages/SettingsPage";
import { TemplatesPage } from "./pages/TemplatesPage";
import type {
  AuthMeResponse,
  MfaChallengeState,
  OAuthExchangeResponse,
  SettingsData,
  UserInfo,
} from "./types";

const THEME_KEY = "cais_theme";

function loadInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignorar falha de armazenamento local
  }
  return "light";
}

function persistTheme(next: ThemeMode): void {
  document.documentElement.setAttribute("data-theme", next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // ignorar falha de armazenamento local
  }
}

export function App(): JSX.Element {
  const { t } = useI18n();
  const [theme, setTheme] = useState<ThemeMode>(loadInitialTheme);
  const [path, setPath] = useState<string>(() => window.location.pathname || "/");
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [user, setUser] = useState<UserInfo | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [mfaChallenge, setMfaChallenge] = useState<MfaChallengeState | null>(null);
  const bootHandledRef = useRef(false);

  useLayoutEffect(() => {
    persistTheme(theme);
  }, [theme]);

  const navigate = useCallback((nextPath: string) => {
    const parsed = new URL(nextPath, window.location.origin);
    const full = `${parsed.pathname}${parsed.search}`;
    if (full !== `${window.location.pathname}${window.location.search}`) {
      window.history.pushState(null, "", full);
    }
    setPath(parsed.pathname);
    window.scrollTo({ top: 0 });
  }, []);

  useEffect(() => {
    const onPop = () => setPath(window.location.pathname || "/");
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const syncSettingsLocale = useCallback(async (current: UserInfo | null | undefined) => {
    if (!canAccessSettings(current)) return;
    try {
      const s = await apiFetch<SettingsData>("/api/settings", { skipAuthRedirect: true });
      if (s?.language) applyBackendLocale(s.language);
    } catch {
      // ignorar se indisponível ou se cargo não acessa /api/settings
    }
  }, []);

  const hydrateUserMe = useCallback(async () => {
    try {
      const me = await apiFetch<AuthMeResponse>("/api/auth/me", { skipAuthRedirect: true });
      if (me?.authenticated) {
        setUser(me.user ?? null);
        setAuthenticated(true);
        void syncSettingsLocale(me.user ?? null);
        return true;
      }
    } catch {
      // ignorar
    }
    return false;
  }, [syncSettingsLocale]);

  useEffect(() => {
    onUnauthorized(() => {
      clearStoredToken();
      setAuthenticated(false);
      setUser(null);
      setAuthNotice(t("auth.sessionExpired"));
    });
  }, [t]);

  useEffect(() => {
    if (bootHandledRef.current) return;
    bootHandledRef.current = true;

    const searchParams = new URLSearchParams(window.location.search);
    const queryErr = searchParams.get("auth_error");
    if (queryErr) {
      setAuthError(queryErr);
      searchParams.delete("auth_error");
      const nextSearch = searchParams.toString();
      const cleanUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`;
      window.history.replaceState(null, "", cleanUrl);
    }

    const rawHash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
    const hashParams = new URLSearchParams(rawHash);
    const oauthTicket = hashParams.get("oauth_ticket");
    const mfaToken = hashParams.get("mfa_challenge");

    if (oauthTicket || mfaToken) {
      const cleanUrl = `${window.location.pathname}${window.location.search}`;
      window.history.replaceState(null, "", cleanUrl);
    }

    if (oauthTicket) {
      apiJson<OAuthExchangeResponse>(
        "POST",
        "/api/auth/oauth/exchange",
        { ticket: oauthTicket },
        { skipAuthRedirect: true },
      )
        .then(async (res) => {
          if (!res?.token) {
            setAuthenticated(false);
            setAuthNotice(t("auth.errOAuthFailed"));
            return;
          }
          setStoredToken(res.token, true);
          setUser(res.user ?? null);
          setAuthenticated(true);
          await hydrateUserMe();
        })
        .catch((err) => {
          setAuthenticated(false);
          setAuthNotice((err as Error)?.message || t("auth.errOAuthFailed"));
        })
        .finally(() => setCheckingAuth(false));
      return;
    }

    if (mfaToken) {
      setMfaChallenge({
        challenge: mfaToken,
        provider: hashParams.get("provider") || undefined,
        email: hashParams.get("email") || undefined,
      });
      setAuthenticated(false);
      setCheckingAuth(false);
      return;
    }

    apiFetch<AuthMeResponse>("/api/auth/me", { skipAuthRedirect: true })
      .then((res) => {
        if (res?.authenticated) {
          setAuthenticated(true);
          setUser(res.user ?? null);
          void syncSettingsLocale(res.user ?? null);
        } else {
          setAuthenticated(false);
        }
      })
      .catch(() => {
        setAuthenticated(false);
      })
      .finally(() => setCheckingAuth(false));
  }, [hydrateUserMe, syncSettingsLocale, t]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === "dark" ? "light" : "dark";
      persistTheme(next);
      return next;
    });
  }, []);

  const handleLoginSuccess = (loggedUser: UserInfo | null) => {
    setAuthNotice(null);
    setAuthError(null);
    setMfaChallenge(null);
    setUser(loggedUser);
    setAuthenticated(true);
    void hydrateUserMe();
  };

  const handleLogout = async () => {
    try {
      await apiJson("POST", "/api/auth/logout", undefined, { skipAuthRedirect: true });
    } catch {
      // ignorar erro de logout remoto e limpar sessão local
    }
    clearStoredToken();
    setAuthenticated(false);
    setUser(null);
  };

  if (checkingAuth) {
    return (
      <div class="boot-loader muted mono">
        {t("common.loading")}
      </div>
    );
  }

  if (!authenticated) {
    return (
      <>
        <LoginPage
          theme={theme}
          onToggleTheme={toggleTheme}
          onSuccess={handleLoginSuccess}
          initialNotice={authNotice}
          authError={authError}
          mfaChallenge={mfaChallenge}
          onClearMfaChallenge={() => setMfaChallenge(null)}
        />
        <ToastContainer />
      </>
    );
  }

  const appDetailMatch = /^\/apps\/(\d+)\/?$/.exec(path);

  let page: JSX.Element;
  if (appDetailMatch) {
    page = <AppDetailPage appId={Number(appDetailMatch[1])} user={user} onNavigate={navigate} />;
  } else if (path === "/apps") {
    page = <AppsPage user={user} onNavigate={navigate} />;
  } else if (/^\/new\/?$/.test(path)) {
    page = <NewProjectPage user={user} onNavigate={navigate} />;
  } else if (/^\/new\/import\/?$/.test(path)) {
    page = <NewImportPage user={user} onNavigate={navigate} />;
  } else if (/^\/new\/manual\/?$/.test(path)) {
    page = <NewManualPage user={user} onNavigate={navigate} />;
  } else if (path === "/databases") {
    page = <DatabasesPage user={user} />;
  } else if (path === "/templates") {
    page = <TemplatesPage user={user} onNavigate={navigate} />;
  } else if (path === "/backups") {
    page = <BackupsPage user={user} />;
  } else if (path === "/alerts") {
    page = <AlertsPage user={user} />;
  } else if (path === "/integrations") {
    page = <IntegrationsPage user={user} />;
  } else if (path === "/account") {
    page = <AccountPage user={user} onUserUpdated={setUser} onNavigate={navigate} />;
  } else if (path === "/settings") {
    page = (
      <SettingsPage
        currentUser={user}
        onUserUpdated={setUser}
        onNavigate={navigate}
      />
    );
  } else {
    page = <DashboardPage user={user} onNavigate={navigate} />;
  }

  return (
    <>
      <Layout
        currentPath={path}
        onNavigate={navigate}
        theme={theme}
        onToggleTheme={toggleTheme}
        user={user}
        onLogout={() => void handleLogout()}
      >
        {page}
      </Layout>
      <ToastContainer />
    </>
  );
}
