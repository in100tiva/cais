import { useState } from "preact/hooks";
import type { ComponentChildren, JSX } from "preact";
import { useI18n } from "../i18n";
import type { UserInfo } from "../types";
import { Icon, type IconName } from "./Icon";
import { LangCompactSelect } from "./LangSelector";

export type ThemeMode = "dark" | "light";

interface LayoutProps {
  currentPath: string;
  onNavigate: (path: string) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  user: UserInfo | null;
  onLogout: () => void;
  children: ComponentChildren;
}

interface NavEntry {
  path: string;
  labelKey: string;
  icon: IconName;
  matchPrefix?: boolean;
}

const NAV_ITEMS: NavEntry[] = [
  { path: "/", labelKey: "nav.dashboard", icon: "dashboard" },
  { path: "/apps", labelKey: "nav.apps", icon: "apps", matchPrefix: true },
  { path: "/databases", labelKey: "nav.databases", icon: "database" },
  { path: "/templates", labelKey: "nav.templates", icon: "catalog" },
  { path: "/backups", labelKey: "nav.backups", icon: "backup" },
  { path: "/alerts", labelKey: "nav.alerts", icon: "alert" },
  { path: "/integrations", labelKey: "nav.integrations", icon: "plug" },
  { path: "/settings", labelKey: "nav.settings", icon: "settings" },
];

export function Layout({
  currentPath,
  onNavigate,
  theme,
  onToggleTheme,
  user,
  onLogout,
  children,
}: LayoutProps): JSX.Element {
  const { t } = useI18n();
  const [mobileOpen, setMobileOpen] = useState(false);

  const go = (path: string) => {
    setMobileOpen(false);
    onNavigate(path);
  };

  return (
    <div class="app-shell">
      {mobileOpen && <div class="sidebar-backdrop" onClick={() => setMobileOpen(false)} />}

      <aside class={`sidebar${mobileOpen ? " open" : ""}`}>
        <div class="sidebar-brand">
          <div class="brand-mark">
            <span class="brand-icon">C</span>
            <span>Cais</span>
          </div>
          <button
            type="button"
            class="btn btn-ghost btn-icon btn-sm"
            onClick={onToggleTheme}
            title={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
            aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
          </button>
        </div>

        <nav class="sidebar-nav" aria-label={t("nav.menu")}>
          {NAV_ITEMS.map((item) => {
            const active = item.matchPrefix
              ? currentPath === item.path || currentPath.startsWith(`${item.path}/`)
              : currentPath === item.path;
            return (
              <a
                key={item.path}
                href={item.path}
                class={`nav-item${active ? " active" : ""}`}
                onClick={(e) => {
                  e.preventDefault();
                  go(item.path);
                }}
              >
                <Icon name={item.icon} size={16} />
                <span>{t(item.labelKey)}</span>
              </a>
            );
          })}
          <a href="/status" target="_blank" rel="noopener noreferrer" class="nav-item">
            <Icon name="external" size={16} />
            <span>{t("nav.statusPage")}</span>
          </a>
        </nav>

        <div class="sidebar-footer">
          <div class="sidebar-controls">
            <LangCompactSelect />
          </div>
          <div class="user-strip">
            <span class="user-strip-name">{user?.name || user?.email || user?.role || t("settings.roleAdmin")}</span>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={onLogout}
              title={t("auth.signOut")}
            >
              <Icon name="logout" size={14} />
              <span>{t("auth.signOut")}</span>
            </button>
          </div>
        </div>
      </aside>

      <div class="main-area">
        <header class="mobile-topbar">
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            aria-label={t("nav.menu")}
            onClick={() => setMobileOpen(true)}
          >
            <Icon name="menu" size={18} />
            <span>Cais</span>
          </button>
          <div class="row" style={{ gap: "6px" }}>
            <button
              type="button"
              class="btn btn-ghost btn-icon btn-sm"
              aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
              onClick={onToggleTheme}
            >
              <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
            </button>
          </div>
        </header>

        <main class="page-wrap">{children}</main>
      </div>
    </div>
  );
}
