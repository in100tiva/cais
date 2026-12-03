import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { SelectMenu, type SelectOption } from "../dropdown";
import { Icon } from "../Icon";
import { pushToast } from "../Toast";
import { Toggle } from "../Toggle";
import { useI18n } from "../../i18n";
import { dominioValido, limparDominio, wwwDaRaiz } from "../../lib/domains";
import type { AppDomain } from "../../types";
import { DomainCard } from "./DomainCard";

export function TabDomains({
  appId,
  canEdit = true,
  canUploadTls = true,
}: {
  appId: number;
  canEdit?: boolean;
  canUploadTls?: boolean;
}): JSX.Element {
  const { t } = useI18n();
  const [domains, setDomains] = useState<AppDomain[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [domain, setDomain] = useState("");
  const [comWww, setComWww] = useState(true);
  const [isPrimary, setIsPrimary] = useState(false);
  const [redirectWww, setRedirectWww] = useState("");
  const [basicUser, setBasicUser] = useState("");
  const [basicPass, setBasicPass] = useState("");
  const [maintenance, setMaintenance] = useState(false);
  const [portOverride, setPortOverride] = useState("");

  // Custom TLS PEM
  const [tlsDomain, setTlsDomain] = useState("");
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<unknown>(`/api/apps/${appId}/domains`);
      setDomains(extractArray<AppDomain>(res, ["domains"]));
      setLoadError(null);
    } catch (err) {
      setLoadError((err as Error).message);
    }
  }, [appId]);

  useEffect(() => {
    void load();
  }, [load]);

  const limpo = limparDominio(domain);
  const www = wwwDaRaiz(limpo);

  const handleAddDomain = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", `/api/apps/${appId}/domains`, {
        domain: limpo,
        is_primary: isPrimary,
        redirect_www: redirectWww || null,
        basic_auth_user: basicUser.trim() || null,
        basic_auth_password: basicPass || null,
        maintenance_mode: maintenance,
        port_override: portOverride.trim() ? Number(portOverride) : null,
      });
      // O redirecionamento escolhido à mão em "Opções avançadas" vence a oferta do www.
      const criarWww = www && comWww && !redirectWww;
      // O principal já existe: o formulário limpa antes do www, para uma falha dele não deixar o principal "pendente".
      setDomain("");
      setIsPrimary(false);
      setRedirectWww("");
      setBasicUser("");
      setBasicPass("");
      setMaintenance(false);
      setPortOverride("");
      if (criarWww) {
        await apiJson("POST", `/api/apps/${appId}/domains`, { domain: www, redirect_www: "to_apex" });
      }
      pushToast("success", t("common.created"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
      void load();
    }
  };

  const handleDeleteDomain = async (domId: number) => {
    try {
      await apiJson("DELETE", `/api/apps/${appId}/domains/${domId}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleUploadTls = async (e: Event) => {
    e.preventDefault();
    try {
      const combinedPem = keyPem.trim() ? `${certPem.trim()}\n${keyPem.trim()}` : certPem.trim();
      await apiJson("POST", "/api/tls/custom", {
        domain: tlsDomain.trim(),
        cert_pem: certPem.trim(),
        key_pem: keyPem.trim(),
        pem: combinedPem,
      });
      pushToast("success", t("appDomains.tlsUploaded"));
      setTlsDomain("");
      setCertPem("");
      setKeyPem("");
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const redirectOptions: SelectOption[] = [
    { value: "", label: t("appDomains.redirectNone") },
    { value: "to_www", label: t("appDomains.redirectToWww") },
    { value: "to_apex", label: t("appDomains.redirectToApex") },
  ];

  return (
    <div class="stack tab-panel">
      <div class="card stack">
        <div>
          <div class="kicker">01 · {t("apps.tabDomains")}</div>
          <h3 class="card-title" style={{ marginBottom: 0 }}>
            {t("appDomains.title")}
          </h3>
        </div>
        {canEdit && (
        <form class="stack" onSubmit={handleAddDomain}>
          <div class="field">
            <label class="field-label" for="novo-dominio">{t("appDomains.addDomain")}</label>
            <div class="row">
              <input
                id="novo-dominio"
                class="input mono"
                style={{ flex: 1 }}
                required
                placeholder={t("appDomains.domainPlaceholder")}
                value={domain}
                aria-invalid={domain.trim() !== "" && !dominioValido(limpo)}
                onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
              />
              <button type="submit" class="btn btn-primary" disabled={!dominioValido(limpo)}>
                <Icon name="plus" size={14} />
                <span>{t("common.add")}</span>
              </button>
            </div>
          </div>
          {www && !redirectWww && (
            <Toggle checked={comWww} onChange={setComWww} label={t("appDomains.alsoWww", { www, domain: limpo })} />
          )}
          <details>
            <summary class="muted" style={{ cursor: "pointer" }}>{t("appDomains.advanced")}</summary>
            <div class="stack" style={{ paddingTop: "12px" }}>
              <div class="grid-2">
                <div class="field">
                  <label class="field-label">{t("appDomains.redirectWww")}</label>
                  <SelectMenu
                    value={redirectWww}
                    options={redirectOptions}
                    onChange={setRedirectWww}
                    ariaLabel={t("appDomains.redirectWww")}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="dominio-porta">{t("appDomains.portOverride")}</label>
                  <input
                    id="dominio-porta"
                    class="input mono tabular-nums"
                    type="number"
                    min={1}
                    max={65535}
                    value={portOverride}
                    onInput={(e) => setPortOverride((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="dominio-usuario">{t("appDomains.basicAuthUser")}</label>
                  <input
                    id="dominio-usuario"
                    class="input mono"
                    autocomplete="off"
                    value={basicUser}
                    onInput={(e) => setBasicUser((e.target as HTMLInputElement).value)}
                  />
                </div>
                <div class="field">
                  <label class="field-label" for="dominio-senha">{t("appDomains.basicAuthPass")}</label>
                  <input
                    id="dominio-senha"
                    class="input mono"
                    type="password"
                    autocomplete="new-password"
                    value={basicPass}
                    onInput={(e) => setBasicPass((e.target as HTMLInputElement).value)}
                  />
                </div>
              </div>
              <div class="row" style={{ gap: "18px" }}>
                <Toggle checked={isPrimary} onChange={setIsPrimary} label={t("appDomains.isPrimary")} />
                <Toggle checked={maintenance} onChange={setMaintenance} label={t("appDomains.maintenanceMode")} />
              </div>
            </div>
          </details>
        </form>
        )}

        {loadError && <div class="notice notice-err">{t("appDomains.loadError", { error: loadError })}</div>}
        {domains.length === 0 && !loadError ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appDomains.noDomains")}
          </p>
        ) : (
          domains.map((d) => (
            <DomainCard
              key={d.id}
              appId={appId}
              item={d}
              onDelete={canEdit ? () => void handleDeleteDomain(d.id) : undefined}
            />
          ))
        )}
      </div>

      {canUploadTls && (
      <div class="card stack">
        <div>
          <div class="kicker">02 · TLS · PEM</div>
          <h3 class="card-title" style={{ marginBottom: "4px" }}>
            {t("appDomains.customTlsTitle")}
          </h3>
          <p class="muted" style={{ margin: 0, fontSize: "13px" }}>
            {t("appDomains.customTlsDesc")}
          </p>
        </div>

        <form class="stack" onSubmit={handleUploadTls}>
          <div class="field">
            <label class="field-label">{t("appDomains.tlsDomain")}</label>
            <input
              class="input mono"
              required
              placeholder={t("appDomains.domainPlaceholder")}
              value={tlsDomain}
              onInput={(e) => setTlsDomain((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("appDomains.tlsCertPem")}</label>
              <textarea
                class="textarea mono"
                required
                placeholder="-----BEGIN CERTIFICATE-----"
                value={certPem}
                onInput={(e) => setCertPem((e.target as HTMLTextAreaElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appDomains.tlsKeyPem")}</label>
              <textarea
                class="textarea mono"
                required
                placeholder="-----BEGIN PRIVATE KEY-----"
                value={keyPem}
                onInput={(e) => setKeyPem((e.target as HTMLTextAreaElement).value)}
              />
            </div>
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="submit" class="btn btn-sm">
              <Icon name="lock" size={14} />
              <span>{t("appDomains.uploadTls")}</span>
            </button>
          </div>
        </form>
      </div>
      )}
    </div>
  );
}
