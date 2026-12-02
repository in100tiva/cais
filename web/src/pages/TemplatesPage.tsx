import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { AppView, Environment, OneClickTemplate, Project } from "../types";

export function TemplatesPage({ onNavigate }: { onNavigate: (path: string) => void }): JSX.Element {
  const { t } = useI18n();
  const [templates, setTemplates] = useState<OneClickTemplate[]>([]);
  const [apps, setApps] = useState<AppView[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [envsByProject, setEnvsByProject] = useState<Record<number, Environment[]>>({});
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [loading, setLoading] = useState(true);

  const [selected, setSelected] = useState<OneClickTemplate | null>(null);
  const [serviceName, setServiceName] = useState("");
  const [domain, setDomain] = useState("");
  const [projectId, setProjectId] = useState("");
  const [envId, setEnvId] = useState("");
  const [wireAppId, setWireAppId] = useState("");
  const [deploying, setDeploying] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const [tRes, aRes, pRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/templates"),
      apiFetch<unknown>("/api/apps"),
      apiFetch<unknown>("/api/projects"),
    ]);
    if (tRes.status === "fulfilled") {
      setTemplates(extractArray<OneClickTemplate>(tRes.value, ["templates"]));
    }
    if (aRes.status === "fulfilled") {
      setApps(extractArray<AppView>(aRes.value, ["apps"]));
    }
    if (pRes.status === "fulfilled") {
      const pList = extractArray<Project>(pRes.value, ["projects"]);
      setProjects(pList);
      const envEntries = await Promise.allSettled(
        pList.map(async (p) => {
          const r = await apiFetch<unknown>(`/api/projects/${p.id}/environments`);
          return [p.id, extractArray<Environment>(r, ["environments"])] as const;
        }),
      );
      const map: Record<number, Environment[]> = {};
      for (const e of envEntries) {
        if (e.status === "fulfilled") map[e.value[0]] = e.value[1];
      }
      setEnvsByProject(map);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const categories = [...new Set(templates.map((tpl) => tpl.category).filter(Boolean) as string[])];

  const filtered = templates.filter((tpl) => {
    if (category && tpl.category !== category) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        tpl.name.toLowerCase().includes(q) ||
        tpl.slug.toLowerCase().includes(q) ||
        (tpl.description || "").toLowerCase().includes(q)
      );
    }
    return true;
  });

  const openModal = (tpl: OneClickTemplate) => {
    setSelected(tpl);
    setServiceName(tpl.slug);
    setDomain("");
    setWireAppId("");
  };

  const handleDeploy = async (e: Event) => {
    e.preventDefault();
    if (!selected) return;
    setDeploying(true);
    try {
      const res = await apiJson<{ app?: { id?: number }; app_id?: number; id?: number }>(
        "POST",
        `/api/templates/${selected.slug}/deploy`,
        {
          name: serviceName.trim(),
          app_name: serviceName.trim(),
          domain: domain.trim() || null,
          environment_id: envId ? Number(envId) : null,
          wire_app_id: wireAppId ? Number(wireAppId) : null,
        },
      );
      pushToast("success", t("templates.deployStarted", { name: selected.name }));
      setSelected(null);
      const createdId = res?.app?.id ?? res?.app_id ?? res?.id;
      if (createdId) {
        onNavigate(`/apps/${createdId}`);
      }
    } catch (err) {
      pushToast("error", (err as Error).message);
    } finally {
      setDeploying(false);
    }
  };

  const availEnvs = projectId ? envsByProject[Number(projectId)] || [] : [];

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("templates.title")}</h1>
          <p class="page-subtitle">{t("templates.subtitle")}</p>
        </div>
      </div>

      <div class="card">
        <div class="row">
          <div style={{ flex: "2 1 240px" }}>
            <input
              class="input"
              type="search"
              placeholder={t("templates.searchPlaceholder")}
              value={search}
              onInput={(e) => setSearch((e.target as HTMLInputElement).value)}
            />
          </div>
          {categories.length > 0 && (
            <div style={{ flex: "1 1 170px" }}>
              <select
                class="select"
                value={category}
                onChange={(e) => setCategory((e.target as HTMLSelectElement).value)}
              >
                <option value="">{t("templates.allCategories")}</option>
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div class="empty-state">
          <Icon name="catalog" size={28} />
          <h3>{loading ? t("common.loading") : t("templates.emptyTitle")}</h3>
          {!loading && <p>{t("templates.emptyDesc")}</p>}
        </div>
      ) : (
        <div class="grid-3">
          {filtered.map((tpl) => (
            <div key={tpl.slug} class="card stack" style={{ justifyContent: "space-between" }}>
              <div>
                <div class="row-between" style={{ marginBottom: "8px" }}>
                  <strong style={{ fontSize: "15.5px" }}>{tpl.name}</strong>
                  {tpl.category && <span class="badge">{tpl.category}</span>}
                </div>
                <p class="muted" style={{ margin: "0 0 10px", fontSize: "13px" }}>
                  {tpl.description || tpl.slug}
                </p>
                {(() => {
                  const wireKeys = Array.isArray(tpl.wires)
                    ? tpl.wires
                    : tpl.wires
                      ? Object.keys(tpl.wires)
                      : [];
                  return wireKeys.length > 0 ? (
                    <div class="row" style={{ gap: "4px" }}>
                      {wireKeys.map((w) => (
                        <span key={w} class="badge mono">
                          {w}
                        </span>
                      ))}
                    </div>
                  ) : null;
                })()}
              </div>
              <div class="row-between" style={{ paddingTop: "8px", borderTop: "1px solid var(--border)" }}>
                <span class="mono muted" style={{ fontSize: "11.5px" }}>
                  {tpl.image || tpl.slug}
                </span>
                <button type="button" class="btn btn-primary btn-sm" onClick={() => openModal(tpl)}>
                  <Icon name="rocket" size={13} />
                  <span>{t("templates.deployBtn")}</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal
        open={Boolean(selected)}
        title={t("templates.modalTitle", { name: selected?.name || "" })}
        onClose={() => setSelected(null)}
      >
        <form class="stack" onSubmit={handleDeploy}>
          <div class="notice">{t("templates.secretsHint")}</div>
          <div class="field">
            <label class="field-label">{t("templates.serviceName")}</label>
            <input
              class="input mono"
              required
              value={serviceName}
              onInput={(e) => setServiceName((e.target as HTMLInputElement).value)}
            />
          </div>

          {projects.length > 0 && (
            <div class="grid-2">
              <div class="field">
                <label class="field-label">{t("apps.selectProject")}</label>
                <select
                  class="select"
                  value={projectId}
                  onChange={(e) => {
                    setProjectId((e.target as HTMLSelectElement).value);
                    setEnvId("");
                  }}
                >
                  <option value="">{t("common.none")}</option>
                  {projects.map((p) => (
                    <option key={p.id} value={String(p.id)}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </div>
              <div class="field">
                <label class="field-label">{t("apps.selectEnv")}</label>
                <select
                  class="select"
                  value={envId}
                  disabled={!projectId}
                  onChange={(e) => setEnvId((e.target as HTMLSelectElement).value)}
                >
                  <option value="">{t("common.none")}</option>
                  {availEnvs.map((env) => (
                    <option key={env.id} value={String(env.id)}>
                      {env.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}

          <div class="field">
            <label class="field-label">{t("templates.domainOptional")}</label>
            <input
              class="input mono"
              placeholder={t("appDomains.domainPlaceholder")}
              value={domain}
              onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
            />
          </div>

          {apps.length > 0 && (
            <div class="field">
              <label class="field-label">{t("templates.wireApp")}</label>
              <select
                class="select"
                value={wireAppId}
                onChange={(e) => setWireAppId((e.target as HTMLSelectElement).value)}
              >
                <option value="">{t("templates.noWire")}</option>
                {apps.map((a) => (
                  <option key={a.id} value={String(a.id)}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" class="btn" onClick={() => setSelected(null)}>
              {t("common.cancel")}
            </button>
            <button type="submit" class="btn btn-primary" disabled={deploying}>
              {deploying ? t("common.creating") : t("templates.deployBtn")}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
