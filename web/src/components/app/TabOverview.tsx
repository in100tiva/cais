import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, extractArray } from "../../api";
import { Icon } from "../Icon";
import { type BadgeTone, StatusBadge } from "../StatusBadge";
import { useI18n } from "../../i18n";
import type { AppTab, SettingsSection } from "../../lib/appTabs";
import { instante, tempoRelativo } from "../../lib/importRepo";
import type { AppDomain, AppView, Deployment } from "../../types";

/**
 * Visão geral do projeto: card do deploy de produção, domínios e origem.
 * simplificação: o card não acompanha um deploy em andamento (sem polling); recarregar
 * a página ou trocar de aba atualiza. Polling fica para o PR 4.
 */
export function TabOverview({
  app,
  canUpdate,
  onTab,
  onDeploy,
}: {
  app: AppView;
  canUpdate: boolean;
  onTab: (tab: AppTab, section?: SettingsSection) => void;
  onDeploy: () => void;
}): JSX.Element {
  const { t, locale } = useI18n();
  const deployId = app.latest_deployment_id ?? null;
  const [deploy, setDeploy] = useState<Deployment | null>(null);
  // null = ainda não carregou ou falhou: não mostrar "Nenhum domínio" nesse caso.
  const [domains, setDomains] = useState<AppDomain[] | null>(null);
  const [carregando, setCarregando] = useState(true);
  const [erro, setErro] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setCarregando(true);
    setErro(null);
    const pedidoDeploy =
      deployId === null
        ? Promise.resolve<Deployment | null>(null)
        : apiFetch<Deployment>(`/api/deployments/${deployId}`, { signal: controller.signal });
    const pedidoDominios = apiFetch<unknown>(`/api/apps/${app.id}/domains`, {
      signal: controller.signal,
    });
    // Pedidos independentes: a falha de um não esconde o resultado do outro.
    void Promise.allSettled([pedidoDeploy, pedidoDominios]).then(([dep, dom]) => {
      if (controller.signal.aborted) return;
      setDeploy(dep.status === "fulfilled" ? dep.value : null);
      setDomains(dom.status === "fulfilled" ? extractArray<AppDomain>(dom.value, ["domains"]) : null);
      const falhas = [dep, dom].flatMap((r) => (r.status === "rejected" ? [(r.reason as Error).message] : []));
      setErro(falhas.length > 0 ? falhas.join(" · ") : null);
      setCarregando(false);
    });
    return () => controller.abort();
  }, [app.id, deployId]);

  const statusDoDeploy = (status: string): { tone: BadgeTone; label: string } => {
    switch (status) {
      case "succeeded":
        return { tone: "ok", label: t("overview.statusReady") };
      case "running":
        return { tone: "accent", label: t("overview.statusBuilding") };
      case "queued":
        return { tone: "accent", label: t("overview.statusQueued") };
      case "failed":
        return { tone: "err", label: t("overview.statusFailed") };
      case "cancelled":
        return { tone: "neutral", label: t("overview.statusCancelled") };
      default:
        return { tone: "neutral", label: status };
    }
  };

  // Lista recém-carregada vence o app em memória (que fica velho depois de editar domínios).
  const dominioPrincipal = domains?.[0]?.domain ?? app.primary_domain ?? null;
  const commit = deploy?.commit_sha ? deploy.commit_sha.slice(0, 7) : null;

  return (
    <section class="card stack" aria-labelledby="overview-deploy-title">
      <h2 id="overview-deploy-title" class="card-title heading">
        {t("overview.cardTitle")}
      </h2>

      {erro && <div class="notice notice-err">{erro}</div>}
      {carregando && !deploy && !erro && <div class="muted">{t("common.loading")}</div>}

      <div class="overview-fields">
        {deploy && (
          <div class="overview-field">
            <span class="muted overview-label">{t("overview.deployment")}</span>
            <button type="button" class="btn btn-ghost btn-sm mono" onClick={() => onTab("deployments")}>
              #{deploy.id}
            </button>
          </div>
        )}

        <div class="overview-field">
          <span class="muted overview-label">{t("overview.domains")}</span>
          {domains === null ? (
            <span class="muted">—</span>
          ) : domains.length > 0 ? (
            <div class="stack">
              {domains.map((d) => (
                <a
                  key={d.id}
                  class="mono"
                  href={`https://${d.domain}`}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  https://{d.domain}
                </a>
              ))}
            </div>
          ) : (
            <div class="stack">
              <span class="muted">{t("overview.noDomains")}</span>
              {canUpdate && (
                <button
                  type="button"
                  class="btn btn-sm"
                  onClick={() => onTab("settings", "domains")}
                >
                  {t("overview.addDomain")}
                </button>
              )}
            </div>
          )}
        </div>

        {deploy && (
          <div class="overview-field">
            <span class="muted overview-label">{t("overview.status")}</span>
            <StatusBadge {...statusDoDeploy(deploy.status)} />
          </div>
        )}

        {deploy && (
          <div class="overview-field">
            <span class="muted overview-label">{t("overview.created")}</span>
            <time
              dateTime={deploy.created_at}
              title={new Date(instante(deploy.created_at)).toLocaleString(locale)}
            >
              {tempoRelativo(deploy.created_at, Date.now(), locale)}
            </time>
          </div>
        )}

        <div class="overview-field">
          <span class="muted overview-label">{t("overview.origin")}</span>
          {app.source_kind === "git" ? (
            <div class="row mono" style={{ gap: "8px" }}>
              {app.git_ref && <span>{app.git_ref}</span>}
              {commit && <span class="muted">{commit}</span>}
            </div>
          ) : (
            <span class="mono">{app.source}</span>
          )}
        </div>
      </div>

      {deploy?.error && <div class="notice notice-err">{deploy.error}</div>}

      {!deploy && !carregando && !erro && (
        <div class="stack">
          <span class="muted">{t("overview.noDeploy")}</span>
          {canUpdate && (
            <div>
              <button type="button" class="btn btn-primary btn-sm" onClick={onDeploy}>
                <Icon name="rocket" size={14} />
                <span>{t("apps.deployNow")}</span>
              </button>
            </div>
          )}
        </div>
      )}

      {(deploy || dominioPrincipal) && (
        <div class="card-footer">
          {deploy && (
            <button type="button" class="btn btn-sm" onClick={() => onTab("deployments")}>
              {t("overview.buildLogs")}
            </button>
          )}
          {deploy && canUpdate && (
            <button type="button" class="btn btn-sm" onClick={onDeploy}>
              {t("overview.deployAgain")}
            </button>
          )}
          {dominioPrincipal && (
            <a
              class="btn btn-primary btn-sm"
              href={`https://${dominioPrincipal}`}
              target="_blank"
              rel="noopener noreferrer"
            >
              <Icon name="external" size={14} />
              <span>{t("apps.visit")}</span>
            </a>
          )}
        </div>
      )}
    </section>
  );
}
