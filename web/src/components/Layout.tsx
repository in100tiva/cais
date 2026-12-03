import type { ComponentChildren, JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { useI18n } from "../i18n";
import { canAccessSettings, hasPerm, roleLabelKey } from "../lib/rbac";
import { THEME_TRANSITION_ATTR, toggleThemeCircular } from "../lib/themeTransition";
import type { UserInfo } from "../types";
import { BrandLogo } from "./BrandLogo";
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
  // Rota extra que também acende este item (o "novo projeto" vive fora de /apps).
  alsoActiveAt?: string;
  requiresAdmin?: boolean;
  requiresResource?: string;
}

const NAV_ITEMS: NavEntry[] = [
  { path: "/", labelKey: "nav.dashboard", icon: "dashboard" },
  { path: "/apps", labelKey: "nav.apps", icon: "apps", matchPrefix: true, alsoActiveAt: "/new" },
  { path: "/databases", labelKey: "nav.databases", icon: "database" },
  { path: "/templates", labelKey: "nav.templates", icon: "catalog" },
  { path: "/backups", labelKey: "nav.backups", icon: "backup" },
  { path: "/alerts", labelKey: "nav.alerts", icon: "alert" },
  { path: "/integrations", labelKey: "nav.integrations", icon: "plug", requiresResource: "integrations" },
  { path: "/settings", labelKey: "nav.settings", icon: "settings", requiresAdmin: true },
];

interface SidebarContentProps {
  currentPath: string;
  theme: ThemeMode;
  user: UserInfo | null;
  onNavigateItem: (path: string) => void;
  onToggleTheme: (origin: DOMRect | null) => void;
  onLogout: () => void;
  langAlign: "start" | "end";
}

function SidebarContent({
  currentPath,
  theme,
  user,
  onNavigateItem,
  onToggleTheme,
  onLogout,
  langAlign,
}: SidebarContentProps): JSX.Element {
  const { t } = useI18n();
  const themeBtnRef = useRef<HTMLButtonElement>(null);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const displayName = user?.name || user?.email || t(roleLabelKey(user?.role));
  const initial = displayName.trim().charAt(0).toUpperCase() || "C";
  const showSettings = canAccessSettings(user);
  const visibleNavItems = NAV_ITEMS.filter(
    (item) =>
      (!item.requiresAdmin || showSettings) &&
      (!item.requiresResource || hasPerm(user, item.requiresResource, "read")),
  );
  const accountActive = currentPath === "/account";

  useEffect(() => {
    setAvatarFailed(false);
  }, [user?.avatar_url]);

  return (
    <>
      <div class="sidebar-brand">
        <a
          href="/"
          class="brand-mark"
          aria-label="Cais"
          onClick={(e) => {
            e.preventDefault();
            onNavigateItem("/");
          }}
        >
          <BrandLogo size={32} class="brand-icon" />
          <span class="nav-label brand-wordmark">Cais</span>
        </a>
      </div>

      <nav class="sidebar-nav" aria-label={t("nav.menu")}>
        {visibleNavItems.map((item) => {
          const extra = item.alsoActiveAt;
          const active = item.matchPrefix
            ? currentPath === item.path ||
              currentPath.startsWith(`${item.path}/`) ||
              (extra !== undefined && (currentPath === extra || currentPath.startsWith(`${extra}/`)))
            : currentPath === item.path;
          return (
            <a
              key={item.path}
              href={item.path}
              aria-current={active ? "page" : undefined}
              aria-label={t(item.labelKey)}
              class={`nav-item${active ? " active" : ""}`}
              onClick={(e) => {
                e.preventDefault();
                onNavigateItem(item.path);
              }}
            >
              <Icon name={item.icon} size={16} />
              <span class="nav-label">{t(item.labelKey)}</span>
            </a>
          );
        })}

        <a
          href="/status"
          target="_blank"
          rel="noopener noreferrer"
          aria-label={t("nav.statusPage")}
          class="nav-item"
        >
          <Icon name="external" size={16} />
          <span class="nav-label">{t("nav.statusPage")}</span>
        </a>
      </nav>

      <div class="sidebar-footer">
        <div class="sidebar-divider" aria-hidden="true" />

        <div class="sidebar-lang-wrap">
          <LangCompactSelect align={langAlign} />
        </div>

        <button
          ref={themeBtnRef}
          type="button"
          class="nav-item"
          onClick={() =>
            onToggleTheme(themeBtnRef.current?.getBoundingClientRect() ?? null)
          }
          title={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
          aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
        >
          <Icon name={theme === "dark" ? "sun" : "moon"} size={16} />
          <span class="nav-label">
            {theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
          </span>
        </button>

        <a
          href="/account"
          aria-current={accountActive ? "page" : undefined}
          aria-label={`${displayName} · ${t("account.title")}`}
          title={t("account.title")}
          class={`nav-item user-strip-link${accountActive ? " active" : ""}`}
          onClick={(e) => {
            e.preventDefault();
            onNavigateItem("/account");
          }}
        >
          {user?.avatar_url && !avatarFailed ? (
            <img
              src={user.avatar_url}
              alt={displayName}
              class="user-avatar user-avatar-img"
              onError={() => setAvatarFailed(true)}
            />
          ) : (
            <span class="user-avatar" aria-hidden="true">
              {initial}
            </span>
          )}
          <span class="nav-label user-strip-meta">
            <span class="user-strip-name">{displayName}</span>
            <span class="user-strip-sub">
              <span>{t(roleLabelKey(user?.role))}</span>
              {user?.totp_enabled && <span class="user-strip-2fa mono">2FA</span>}
            </span>
          </span>
        </a>

        <button
          type="button"
          class="nav-item nav-item-muted"
          onClick={onLogout}
          title={t("auth.signOut")}
          aria-label={t("auth.signOut")}
        >
          <Icon name="logout" size={16} />
          <span class="nav-label">{t("auth.signOut")}</span>
        </button>
      </div>
    </>
  );
}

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

  const railRef = useRef<HTMLDivElement>(null);
  const asideRef = useRef<HTMLElement>(null);
  const releaseFocusRef = useRef<(() => void) | null>(null);
  const mainCardRef = useRef<HTMLDivElement>(null);
  const mobileThemeBtnRef = useRef<HTMLButtonElement>(null);
  const mobileMenuBtnRef = useRef<HTMLButtonElement>(null);

  const triggerCircularTheme = (origin: DOMRect | null) => {
    const next: ThemeMode = theme === "dark" ? "light" : "dark";
    toggleThemeCircular({
      origin,
      current: theme,
      next,
      apply: onToggleTheme,
    });
  };

  // Mantém a expansão da sidebar desktop puramente via atributo DOM (sem useState).
  useEffect(() => {
    const rail = railRef.current;
    const aside = asideRef.current;
    if (!rail || !aside) return;

    let pointerTimer: ReturnType<typeof setTimeout> | undefined;
    let focusTimer: ReturnType<typeof setTimeout> | undefined;
    let xDuringTransition: number | null = null;
    let underPointer = false;
    let keyboardFocused = false;

    const applyState = () => {
      const collapsed = underPointer || keyboardFocused ? "nao" : "sim";
      if (aside.dataset.colapsada !== collapsed) {
        aside.dataset.colapsada = collapsed;
      }
    };

    const decide = (inside: boolean) => {
      clearTimeout(pointerTimer);
      pointerTimer = setTimeout(
        () => {
          underPointer = inside;
          applyState();
        },
        inside ? 50 : 120,
      );
    };

    const isThemeTransitioning = () =>
      document.documentElement.hasAttribute(THEME_TRANSITION_ATTR);

    const trackX = (e: PointerEvent) => {
      xDuringTransition = e.clientX;
    };

    const onEnter = (e: PointerEvent) => {
      if (e.pointerType !== "touch") decide(true);
    };

    const onLeave = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      if (isThemeTransitioning()) {
        if (xDuringTransition === null) {
          document.addEventListener("pointermove", trackX, { passive: true });
        }
        xDuringTransition = e.clientX;
        return;
      }
      decide(false);
    };

    const transitionObserver = new MutationObserver(() => {
      if (xDuringTransition === null || isThemeTransitioning()) return;
      document.removeEventListener("pointermove", trackX);
      decide(xDuringTransition < aside.getBoundingClientRect().right);
      xDuringTransition = null;
    });

    const hasKeyboardOrMenuFocus = () => {
      const active = document.activeElement;
      return (
        active !== null &&
        rail.contains(active) &&
        (active.matches(":focus-visible") ||
          active.closest("[data-menu-painel]") !== null ||
          active.getAttribute("aria-expanded") === "true")
      );
    };

    const onFocusIn = () => {
      clearTimeout(focusTimer);
      keyboardFocused = hasKeyboardOrMenuFocus();
      applyState();
    };

    const onFocusOut = () => {
      clearTimeout(focusTimer);
      focusTimer = setTimeout(() => {
        keyboardFocused = hasKeyboardOrMenuFocus();
        applyState();
      }, 150);
    };

    releaseFocusRef.current = () => {
      clearTimeout(focusTimer);
      keyboardFocused = false;
      applyState();
    };

    rail.addEventListener("pointerenter", onEnter);
    rail.addEventListener("pointerleave", onLeave);
    rail.addEventListener("focusin", onFocusIn);
    rail.addEventListener("focusout", onFocusOut);
    transitionObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: [THEME_TRANSITION_ATTR],
    });

    return () => {
      clearTimeout(pointerTimer);
      clearTimeout(focusTimer);
      releaseFocusRef.current = null;
      transitionObserver.disconnect();
      document.removeEventListener("pointermove", trackX);
      rail.removeEventListener("pointerenter", onEnter);
      rail.removeEventListener("pointerleave", onLeave);
      rail.removeEventListener("focusin", onFocusIn);
      rail.removeEventListener("focusout", onFocusOut);
    };
  }, []);

  useEffect(() => {
    if (mainCardRef.current) {
      mainCardRef.current.scrollTop = 0;
    }
    setMobileOpen(false);
  }, [currentPath]);

  useEffect(() => {
    if (!mobileOpen) return;
    const mq = window.matchMedia("(min-width: 960px)");
    const syncBreakpoint = () => {
      if (mq.matches) setMobileOpen(false);
    };
    syncBreakpoint();
    mq.addEventListener("change", syncBreakpoint);
    return () => mq.removeEventListener("change", syncBreakpoint);
  }, [mobileOpen]);

  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (e.key === "Escape") {
        setMobileOpen(false);
        mobileMenuBtnRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen]);

  const navigateFromDesktop = (path: string) => {
    releaseFocusRef.current?.();
    onNavigate(path);
  };

  const navigateFromMobile = (path: string) => {
    setMobileOpen(false);
    onNavigate(path);
  };

  return (
    <div class="app-shell">
      <div ref={railRef} class="sidebar-rail">
        <aside ref={asideRef} data-colapsada="sim" class="sidebar-desktop">
          <div class="sidebar-inner">
            <SidebarContent
              currentPath={currentPath}
              theme={theme}
              user={user}
              onNavigateItem={navigateFromDesktop}
              onToggleTheme={triggerCircularTheme}
              onLogout={onLogout}
              langAlign="start"
            />
          </div>
        </aside>
      </div>

      {mobileOpen && (
        <div class="sidebar-mobile-layer">
          <div
            class="sidebar-backdrop"
            aria-hidden="true"
            onClick={() => {
              setMobileOpen(false);
              mobileMenuBtnRef.current?.focus();
            }}
          />
          <aside
            class="sidebar-drawer"
            role="dialog"
            aria-modal="true"
            aria-label={t("nav.menu")}
          >
            <div class="sidebar-drawer-top">
              <button
                type="button"
                class="btn btn-ghost btn-icon btn-sm"
                aria-label={t("common.close")}
                onClick={() => {
                  setMobileOpen(false);
                  mobileMenuBtnRef.current?.focus();
                }}
              >
                <Icon name="close" size={16} />
              </button>
            </div>
            <div class="sidebar-inner sidebar-inner-drawer">
              <SidebarContent
                currentPath={currentPath}
                theme={theme}
                user={user}
                onNavigateItem={navigateFromMobile}
                onToggleTheme={triggerCircularTheme}
                onLogout={onLogout}
                langAlign="start"
              />
            </div>
          </aside>
        </div>
      )}

      <div ref={mainCardRef} class="main-card">
        <header class="mobile-topbar">
          <button
            ref={mobileMenuBtnRef}
            type="button"
            class="btn btn-ghost btn-sm"
            aria-label={t("nav.menu")}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen(true)}
          >
            <Icon name="menu" size={18} />
            <span class="brand-mark-compact">
              <BrandLogo size={22} />
              <span>Cais</span>
            </span>
          </button>
          <div class="row" style={{ gap: "6px" }}>
            <button
              ref={mobileThemeBtnRef}
              type="button"
              class="btn btn-ghost btn-icon btn-sm"
              aria-label={theme === "dark" ? t("nav.themeLight") : t("nav.themeDark")}
              onClick={() =>
                triggerCircularTheme(
                  mobileThemeBtnRef.current?.getBoundingClientRect() ?? null,
                )
              }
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
