import type { JSX } from "preact";
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { apiFetch } from "../../api";
import { useI18n } from "../../i18n";
import { type DomainCheck, situacaoDoDominio } from "../../lib/domains";
import type { AppDomain } from "../../types";
import { Icon } from "../Icon";
import { type BadgeTone, StatusBadge } from "../StatusBadge";
import { pushToast } from "../Toast";

const INTERVALO_MS = 15_000;
const MAX_TENTATIVAS = 20;

/** Um domínio do app: situação do DNS e do HTTPS e, se faltar algo, o registro pronto para copiar. */
export function DomainCard({
  appId,
  item,
  onDelete,
}: {
  appId: number;
  item: AppDomain;
  onDelete?: () => void;
}): JSX.Element {
  const { t } = useI18n();
  const [check, setCheck] = useState<DomainCheck | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const [verificando, setVerificando] = useState(false);
  const controller = useRef<AbortController | null>(null);

  const verificar = useCallback(async (): Promise<boolean> => {
    controller.current?.abort();
    const atual = new AbortController();
    controller.current = atual;
    setVerificando(true);
    try {
      const c = await apiFetch<DomainCheck>(`/api/apps/${appId}/domains/${item.id}/check`, { signal: atual.signal });
      setCheck(c);
      setErro(null);
      return situacaoDoDominio(c) === "valido";
    } catch (e) {
      if (!atual.signal.aborted) setErro((e as Error).message);
      return false;
    } finally {
      if (!atual.signal.aborted) setVerificando(false);
    }
  }, [appId, item.id]);

  // Confere sozinho até ficar válido: quem acabou de mexer no DNS só espera olhando a tela.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let vivo = true;
    let tentativas = 0;
    const rodar = async () => {
      const pronto = await verificar();
      tentativas += 1;
      if (vivo && !pronto && tentativas < MAX_TENTATIVAS) timer = setTimeout(() => void rodar(), INTERVALO_MS);
    };
    void rodar();
    return () => {
      vivo = false;
      clearTimeout(timer);
      controller.current?.abort();
    };
  }, [verificar]);

  const copiar = async (valor: string) => {
    try {
      await navigator.clipboard.writeText(valor);
      pushToast("success", t("common.copied"));
    } catch {
      pushToast("error", t("common.copyFailed"));
    }
  };

  const situacao = check ? situacaoDoDominio(check) : null;
  const tom: BadgeTone = situacao === "valido" ? "ok" : situacao === "emitindo" ? "accent" : situacao ? "warn" : "neutral";
  const rotulo = situacao ? t(`appDomains.status.${situacao}`) : t("appDomains.status.verificando");

  return (
    <div class="stack" style={{ borderTop: "1px solid var(--border)", paddingTop: "14px", gap: "10px" }}>
      <div class="row-between">
        <div class="row" style={{ gap: "8px", flexWrap: "wrap" }}>
          <a class="mono" style={{ fontWeight: 650 }} href={`https://${item.domain}`} target="_blank" rel="noopener noreferrer">
            {item.domain}
          </a>
          <span aria-live="polite">{!erro && <StatusBadge tone={tom} label={rotulo} />}</span>
          {item.is_default && <span class="badge">{t("appDomains.defaultBadge")}</span>}
          {item.is_primary && <span class="badge badge-accent">{t("appDomains.primaryBadge")}</span>}
          {item.redirect_www && <span class="badge">{t(item.redirect_www === "to_www" ? "appDomains.redirectToWww" : "appDomains.redirectToApex")}</span>}
          {item.has_basic_auth && <span class="badge">{t("appDomains.basicAuthBadge")}</span>}
          {item.maintenance_mode && <span class="badge badge-warn">{t("appDomains.maintenanceBadge")}</span>}
          {item.port_override && <span class="badge mono tabular-nums">:{item.port_override}</span>}
        </div>
        <div class="row" style={{ gap: "4px" }}>
          <button type="button" class="btn btn-ghost btn-sm" disabled={verificando} onClick={() => void verificar()}>
            <Icon name="refresh" size={14} />
            <span>{t("common.refresh")}</span>
          </button>
          {onDelete && (
            <button
              type="button"
              class="btn btn-ghost btn-icon btn-sm"
              aria-label={`${t("common.delete")} ${item.domain}`}
              onClick={onDelete}
            >
              <Icon name="trash" size={14} />
            </button>
          )}
        </div>
      </div>

      {erro && <div class="notice notice-err">{t("appDomains.checkError", { error: erro })}</div>}

      {check && situacao === "pendente" && (
        <div class="notice notice-warn stack" style={{ gap: "10px" }}>
          <span>{t(check.dns.expected.length > 1 ? "appDomains.dnsHelpAny" : "appDomains.dnsHelp")}</span>
          {check.dns.expected.length > 0 ? (
            <div style={{ overflowX: "auto" }}>
              <table class="table">
                <thead>
                  <tr>
                    <th>{t("appDomains.dnsType")}</th>
                    <th>{t("appDomains.dnsName")}</th>
                    <th>{t("appDomains.dnsValue")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {check.dns.expected.map((r) => (
                    <tr key={`${r.type}-${r.value}`}>
                      <td class="mono">{r.type}</td>
                      <td class="mono">{r.name}</td>
                      <td class="mono">{r.value}</td>
                      <td style={{ textAlign: "right" }}>
                        <button
                          type="button"
                          class="btn btn-ghost btn-sm"
                          aria-label={`${t("common.copy")} ${r.value}`}
                          onClick={() => void copiar(r.value)}
                        >
                          <Icon name="copy" size={14} />
                          <span>{t("common.copy")}</span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            check.dns.error && <span>{check.dns.error}</span>
          )}
          {check.dns.found.length > 0 && (
            <span class="muted">{t("appDomains.pointsTo", { ips: check.dns.found.join(", ") })}</span>
          )}
          <span class="muted">{t("appDomains.proxyHint")}</span>
        </div>
      )}
    </div>
  );
}
