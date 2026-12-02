import type { JSX } from "preact";
import { useI18n } from "../i18n";
import type { RbacCrudFlags } from "../types";

const RESOURCE_LABEL_KEYS: Record<string, string> = {
  apps: "rbac.resApps",
  projects: "rbac.resProjects",
  databases: "rbac.resDatabases",
  templates: "rbac.resTemplates",
  backups: "rbac.resBackups",
  alerts: "rbac.resAlerts",
  integrations: "rbac.resIntegrations",
  secrets: "rbac.resSecrets",
  registries: "rbac.resRegistries",
  nodes: "rbac.resNodes",
  tls: "rbac.resTls",
  settings: "rbac.resSettings",
  users: "rbac.resUsers",
  oauth: "rbac.resOAuth",
  tokens: "rbac.resTokens",
  audit: "rbac.resAudit",
  terminal: "rbac.resTerminal",
};

/** Traduz identificador técnico do recurso da matriz RBAC usando i18n com fallback legível. */
export function useResourceLabel(): (resource: string, fallback?: string) => string {
  const { t } = useI18n();
  return (resource: string, fallback?: string) => {
    const key = RESOURCE_LABEL_KEYS[resource];
    if (key) {
      const translated = t(key);
      if (translated !== key) return translated;
    }
    return fallback || resource;
  };
}

/**
 * Chips compactos C / R / U / D no estilo monocromático Vercel para tabelas de RBAC.
 */
export function CrudChips({ flags }: { flags: RbacCrudFlags }): JSX.Element {
  const { t } = useI18n();
  const items: Array<{ code: string; granted: boolean; label: string }> = [
    { code: "C", granted: flags.create, label: t("rbac.actionCreate") },
    { code: "R", granted: flags.read, label: t("rbac.actionRead") },
    { code: "U", granted: flags.update, label: t("rbac.actionUpdate") },
    { code: "D", granted: flags.delete, label: t("rbac.actionDelete") },
  ];

  return (
    <span class="crud-chips">
      {items.map((item) => (
        <span
          key={item.code}
          class={`crud-chip mono${item.granted ? " on" : " off"}`}
          title={`${item.label}: ${item.granted ? t("common.yes") : t("common.no")}`}
          aria-label={`${item.label}: ${item.granted ? t("common.yes") : t("common.no")}`}
        >
          {item.code}
        </span>
      ))}
    </span>
  );
}
