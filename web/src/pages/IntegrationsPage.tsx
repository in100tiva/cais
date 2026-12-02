import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { useI18n } from "../i18n";
import type { IntegrationItem } from "../types";

export function IntegrationsPage(): JSX.Element {
  const { t } = useI18n();
  const [items, setItems] = useState<IntegrationItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<unknown>("/api/integrations")
      .then((res) => setItems(extractArray<IntegrationItem>(res, ["integrations"])))
      .catch(() => setItems([]))
      .finally(() => setLoading(false));
  }, []);

  const defaults: IntegrationItem[] = [
    {
      provider: "cloudflare",
      name: t("integrations.cloudflareName"),
      description: t("integrations.cloudflareDesc"),
      status: "planned",
    },
    {
      provider: "keyhybrid",
      name: t("integrations.keyhybridName"),
      description: t("integrations.keyhybridDesc"),
      status: "planned",
    },
    {
      provider: "github_app",
      name: t("integrations.githubAppName"),
      description: t("integrations.githubAppDesc"),
      status: "planned",
    },
    {
      provider: "tailscale",
      name: t("integrations.tailscaleName"),
      description: t("integrations.tailscaleDesc"),
      status: "planned",
    },
  ];

  const byProvider = new Map(items.map((item) => [item.provider, item]));
  const merged = defaults.map((def) => {
    const live = byProvider.get(def.provider);
    if (!live) return def;
    return {
      ...def,
      ...live,
      name: live.name || def.name,
      description: live.description || def.description,
    };
  });
  for (const extra of items) {
    if (!defaults.some((d) => d.provider === extra.provider)) {
      merged.push(extra);
    }
  }

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("integrations.title")}</h1>
          <p class="page-subtitle">{t("integrations.subtitle")}</p>
        </div>
      </div>

      {!loading && items.length === 0 && (
        <div class="notice row">
          <Icon name="plug" size={16} />
          <span>{t("integrations.emptyNotice")}</span>
        </div>
      )}

      <div class="grid-2">
        {merged.map((item) => {
          const connected = item.status === "connected" || item.status === "configured";
          const available = item.status === "available";
          const tone = connected ? "ok" : available ? "accent" : "neutral";
          const label = connected
            ? t("integrations.statusConnected")
            : available
              ? t("integrations.statusAvailable")
              : t("integrations.statusPlanned");
          return (
            <div key={item.provider} class="card stack" style={{ justifyContent: "space-between" }}>
              <div>
                <div class="row-between" style={{ marginBottom: "8px" }}>
                  <strong style={{ fontSize: "15.5px" }}>{item.name}</strong>
                  <StatusBadge tone={tone} label={label} />
                </div>
                <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
                  {item.description}
                </p>
              </div>
              {item.details && Object.keys(item.details).length > 0 && (
                <div class="row" style={{ gap: "6px" }}>
                  {Object.entries(item.details).map(([k, v]) => (
                    <span key={k} class="badge mono">
                      {k}: {String(v ?? "-")}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
