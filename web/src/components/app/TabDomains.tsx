import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { SelectMenu, type SelectOption } from "../dropdown";
import { Icon } from "../Icon";
import { pushToast } from "../Toast";
import { Toggle } from "../Toggle";
import { useI18n } from "../../i18n";
import type { AppDomain } from "../../types";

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
  const [domain, setDomain] = useState("");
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
    } catch {
      // ignore initial error if endpoint not ready
    }
  }, [appId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAddDomain = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", `/api/apps/${appId}/domains`, {
        domain: domain.trim(),
        is_primary: isPrimary,
        redirect_www: redirectWww || null,
        basic_auth_user: basicUser.trim() || null,
        basic_auth_password: basicPass || null,
        maintenance_mode: maintenance,
        port_override: portOverride.trim() ? Number(portOverride) : null,
      });
      pushToast("success", t("common.created"));
      setDomain("");
      setIsPrimary(false);
      setRedirectWww("");
      setBasicUser("");
      setBasicPass("");
      setMaintenance(false);
      setPortOverride("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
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
          <div class="grid-3">
            <div class="field">
              <label class="field-label">{t("apps.domain")}</label>
              <input
                class="input mono"
                required
                placeholder={t("appDomains.domainPlaceholder")}
                value={domain}
                onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
              />
            </div>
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
              <label class="field-label">{t("appDomains.portOverride")}</label>
              <input
                class="input mono tabular-nums"
                type="number"
                min={1}
                max={65535}
                value={portOverride}
                onInput={(e) => setPortOverride((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("appDomains.basicAuthUser")}</label>
              <input
                class="input mono"
                value={basicUser}
                onInput={(e) => setBasicUser((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appDomains.basicAuthPass")}</label>
              <input
                class="input mono"
                type="password"
                value={basicPass}
                onInput={(e) => setBasicPass((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div class="row-between" style={{ paddingTop: "4px" }}>
            <div class="row" style={{ gap: "18px" }}>
              <Toggle
                checked={isPrimary}
                onChange={setIsPrimary}
                label={t("appDomains.isPrimary")}
              />
              <Toggle
                checked={maintenance}
                onChange={setMaintenance}
                label={t("appDomains.maintenanceMode")}
              />
            </div>
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("appDomains.addDomain")}</span>
            </button>
          </div>
        </form>
        )}

        {domains.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appDomains.noDomains")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {domains.map((d) => (
                  <tr key={d.id}>
                    <td class="mono" style={{ fontWeight: 650 }}>
                      <a href={`https://${d.domain}`} target="_blank" rel="noopener noreferrer">
                        {d.domain}
                      </a>
                    </td>
                    <td>
                      <div class="row" style={{ gap: "6px" }}>
                        {d.is_primary && <span class="badge badge-accent">{t("appDomains.primaryBadge")}</span>}
                        {d.redirect_www && <span class="badge">{d.redirect_www}</span>}
                        {(d.has_basic_auth || d.basic_auth_hash) && (
                          <span class="badge">{t("appDomains.basicAuthBadge")}</span>
                        )}
                        {d.maintenance_mode && (
                          <span class="badge badge-warn">{t("appDomains.maintenanceBadge")}</span>
                        )}
                        {d.port_override && <span class="badge mono tabular-nums">:{d.port_override}</span>}
                      </div>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canEdit && (
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteDomain(d.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
