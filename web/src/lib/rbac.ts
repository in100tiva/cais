import type { BadgeTone } from "../components/StatusBadge";
import type { RbacAction, RbacMatrixResponse, UserInfo, UserRole } from "../types";

const ALL_CRUD: readonly RbacAction[] = ["create", "read", "update", "delete"];
const CRU: readonly RbacAction[] = ["create", "read", "update"];
const CRD: readonly RbacAction[] = ["create", "read", "delete"];
const READ_ONLY: readonly RbacAction[] = ["read"];

const FALLBACK_PERMISSIONS: Record<UserRole, Record<string, readonly RbacAction[]>> = {
  owner: {
    apps: ALL_CRUD,
    projects: ALL_CRUD,
    databases: ALL_CRUD,
    templates: ALL_CRUD,
    backups: ALL_CRUD,
    alerts: ALL_CRUD,
    integrations: ALL_CRUD,
    secrets: ALL_CRUD,
    registries: ALL_CRUD,
    nodes: ALL_CRUD,
    tls: ALL_CRUD,
    settings: ALL_CRUD,
    oauth: ALL_CRUD,
    users: ALL_CRUD,
    tokens: ALL_CRUD,
    audit: READ_ONLY,
    terminal: ALL_CRUD,
  },
  admin: {
    apps: ALL_CRUD,
    projects: ALL_CRUD,
    databases: ALL_CRUD,
    templates: ALL_CRUD,
    backups: ALL_CRUD,
    alerts: ALL_CRUD,
    integrations: ALL_CRUD,
    secrets: ALL_CRUD,
    registries: ALL_CRUD,
    nodes: ALL_CRUD,
    tls: ALL_CRUD,
    settings: ALL_CRUD,
    oauth: ALL_CRUD,
    users: ALL_CRUD,
    tokens: ALL_CRUD,
    audit: READ_ONLY,
    terminal: ALL_CRUD,
  },
  developer: {
    apps: CRU,
    projects: CRU,
    databases: CRU,
    templates: CRU,
    backups: ["read", "update"],
    alerts: CRU,
    integrations: READ_ONLY,
    secrets: READ_ONLY,
    registries: READ_ONLY,
    nodes: READ_ONLY,
    tls: READ_ONLY,
    settings: [],
    oauth: [],
    users: [],
    tokens: CRD,
    audit: [],
    terminal: ["read", "create"],
  },
  intern: {
    apps: READ_ONLY,
    projects: READ_ONLY,
    databases: READ_ONLY,
    templates: READ_ONLY,
    backups: READ_ONLY,
    alerts: READ_ONLY,
    integrations: [],
    secrets: [],
    registries: [],
    nodes: [],
    tls: [],
    settings: [],
    oauth: [],
    users: [],
    tokens: [],
    audit: [],
    terminal: [],
  },
};

const RESOURCE_ALIASES: Record<string, readonly string[]> = {
  alerts: ["notifications", "uptime"],
  integrations: ["secrets", "nodes"],
  oauth: ["settings"],
};

/** Normaliza cargos legados (`member` -> `developer`) para os 4 cargos canônicos. */
export function normalizeRole(role?: string | null): UserRole {
  const raw = (role || "").trim().toLowerCase();
  if (raw === "owner") return "owner";
  if (raw === "admin") return "admin";
  if (raw === "developer" || raw === "member") return "developer";
  return "intern";
}

/**
 * Verifica se o usuário autenticado possui determinada ação CRUD em um recurso.
 * Prioriza o mapa `user.permissions` vindo de `/api/auth/me` e usa matriz local como fallback.
 */
export function hasPerm(
  user: UserInfo | null | undefined,
  resource: string,
  action: RbacAction,
): boolean {
  if (!user) return false;
  const perms = user.permissions;
  if (perms && typeof perms === "object") {
    const direct = perms[resource];
    if (Array.isArray(direct)) {
      return direct.includes(action);
    }
    const aliases = RESOURCE_ALIASES[resource];
    if (aliases) {
      for (const alias of aliases) {
        const list = perms[alias];
        if (Array.isArray(list)) return list.includes(action);
      }
    }
    // Se `terminal` não vier explicitamente no mapa, segue o direito de operar apps (`update`).
    if (resource === "terminal" && Array.isArray(perms.apps)) {
      return perms.apps.includes("update");
    }
  }

  const role = normalizeRole(user.role);
  const roleMap = FALLBACK_PERMISSIONS[role];
  const allowed = roleMap[resource];
  return Array.isArray(allowed) ? allowed.includes(action) : false;
}

/** Verifica se o usuário pode abrir sessão WebSocket de terminal em containers. */
export function canUseTerminal(user: UserInfo | null | undefined): boolean {
  if (!user) return false;
  const perms = user.permissions;
  if (perms && Array.isArray(perms.terminal)) {
    return perms.terminal.length > 0;
  }
  return hasPerm(user, "apps", "update");
}

/** Verifica se o usuário pode acessar Configurações (apenas owner/admin). */
export function canAccessSettings(user: UserInfo | null | undefined): boolean {
  if (!user) return false;
  if (user.permissions && Array.isArray(user.permissions.settings)) {
    return user.permissions.settings.includes("read");
  }
  const role = normalizeRole(user.role);
  return role === "owner" || role === "admin";
}

/** Indica se o usuário opera em perfil exclusivamente de leitura (Estagiário / token read). */
export function isReadOnlyRole(user: UserInfo | null | undefined): boolean {
  if (!user) return false;
  return !hasPerm(user, "apps", "update") && !hasPerm(user, "apps", "create");
}

/** Chave i18n amigável para o cargo. */
export function roleLabelKey(role?: string | null): string {
  const norm = normalizeRole(role);
  if (norm === "owner") return "rbac.roleOwner";
  if (norm === "admin") return "rbac.roleAdmin";
  if (norm === "developer") return "rbac.roleDeveloper";
  return "rbac.roleIntern";
}

/** Tom visual do badge de cargo no design monocromático Notes. */
export function roleBadgeTone(role?: string | null): BadgeTone {
  const norm = normalizeRole(role);
  if (norm === "owner") return "accent";
  if (norm === "admin") return "ok";
  return "neutral";
}

/** Matriz fallback caso `/api/rbac/matrix` ainda não tenha respondido. */
export function buildFallbackRbacMatrix(): RbacMatrixResponse {
  const roles = [
    { role: "owner", label: "Proprietário", description: "Acesso total e gestão de proprietários" },
    { role: "admin", label: "Admin", description: "Gestão completa de infra, OAuth e equipe" },
    { role: "developer", label: "Desenvolvedor", description: "Deploy e operação sem destrutivos críticos" },
    { role: "intern", label: "Estagiário", description: "Somente leitura e 2FA da própria conta" },
  ];

  const resourceKeys = [
    "apps",
    "projects",
    "databases",
    "templates",
    "backups",
    "alerts",
    "registries",
    "integrations",
    "secrets",
    "nodes",
    "tls",
    "settings",
    "oauth",
    "users",
    "tokens",
    "audit",
  ];

  const toFlags = (list: readonly RbacAction[]) => ({
    create: list.includes("create"),
    read: list.includes("read"),
    update: list.includes("update"),
    delete: list.includes("delete"),
  });

  return {
    roles,
    resources: resourceKeys.map((resource) => ({
      resource,
      permissions: {
        owner: toFlags(FALLBACK_PERMISSIONS.owner[resource] || []),
        admin: toFlags(FALLBACK_PERMISSIONS.admin[resource] || []),
        developer: toFlags(FALLBACK_PERMISSIONS.developer[resource] || []),
        intern: toFlags(FALLBACK_PERMISSIONS.intern[resource] || []),
      },
    })),
  };
}
