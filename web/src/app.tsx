import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, clearStoredToken, onUnauthorized } from "./api";
import { Layout, type ThemeMode } from "./components/Layout";
import { ToastContainer } from "./components/Toast";
import { applyBackendLocale, useI18n } from "./i18n";
import { AlertsPage } from "./pages/AlertsPage";
import { AppDetailPage } from "./pages/AppDetailPage";
import { AppsPage } from "./pages/AppsPage";
import { BackupsPage } from "./pages/BackupsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DatabasesPage } from "./pages/DatabasesPage";
import { IntegrationsPage } from "./pages/IntegrationsPage";
import { LoginPage } from "./pages/LoginPage";
import { SettingsPage } from "./pages/SettingsPage";
import { TemplatesPage } from "./pages/TemplatesPage";
import type { AuthMeResponse, SettingsData, UserInfo } from "./types";

const THEME_KEY = "cais_theme";

function loadInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore
  }
  return "dark";
}

export function App(): JSX.Element {
  const { t } = useI18n();
  const [theme, setTheme] = useState<ThemeMode>(loadInitialTheme);
  const [path, setPath] = useState<string>(() => window.location.pathname || "/");
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [user, setUser] = useState<UserInfo | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // ignore
    }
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

  const syncSettingsLocale = useCallback(async () => {
    try {
      const s = await apiFetch<SettingsData>("/api/settings", { skipAuthRedirect: true });
      if (s?.language) applyBackendLocale(s.language);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    onUnauthorized(() => {
      clearStoredToken();
      setAuthenticated(false);
      setUser(null);
      setAuthNotice(t("auth.sessionExpired"));
    });
  }, [t]);

  useEffect(() => {
    apiFetch<AuthMeResponse>("/api/auth/me", { skipAuthRedirect: true })
      .then((res) => {
        if (res?.authenticated) {
          setAuthenticated(true);
          setUser(res.user ?? null);
          void syncSettingsLocale();
        } else {
          setAuthenticated(false);
        }
      })
      .catch(() => {
        setAuthenticated(false);
      })
      .finally(() => setCheckingAuth(false));
  }, [syncSettingsLocale]);

  const toggleTheme = () => setTheme((prev) => (prev === "dark" ? "light" : "dark"));

  const handleLoginSuccess = (loggedUser: UserInfo | null) => {
    setAuthNotice(null);
    setUser(loggedUser);
    setAuthenticated(true);
    void syncSettingsLocale();
  };

  const handleLogout = async () => {
    try {
      await apiJson("POST", "/api/auth/logout", undefined, { skipAuthRedirect: true });
    } catch {
      // ignore
    }
    clearStoredToken();
    setAuthenticated(false);
    setUser(null);
  };

  if (checkingAuth) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center" }} class="muted">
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
        />
        <ToastContainer />
      </>
    );
  }

  const appDetailMatch = /^\/apps\/(\d+)\/?$/.exec(path);

  let page: JSX.Element;
  if (appDetailMatch) {
    page = <AppDetailPage appId={Number(appDetailMatch[1])} onNavigate={navigate} />;
  } else if (path === "/apps") {
    page = <AppsPage onNavigate={navigate} />;
  } else if (path === "/databases") {
    page = <DatabasesPage />;
  } else if (path === "/templates") {
    page = <TemplatesPage onNavigate={navigate} />;
  } else if (path === "/backups") {
    page = <BackupsPage />;
  } else if (path === "/alerts") {
    page = <AlertsPage />;
  } else if (path === "/integrations") {
    page = <IntegrationsPage />;
  } else if (path === "/settings") {
    page = <SettingsPage currentUser={user} onUserUpdated={setUser} />;
  } else {
    page = <DashboardPage onNavigate={navigate} />;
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
