import { useCallback, useEffect, useId, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { Modal } from "../components/Modal";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, Environment, OneClickTemplate, Project, UserInfo } from "../types";

export function TemplatesPage({
  user,
  onNavigate,
}: {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const canDeploy = hasPerm(user, "templates", "create") || hasPerm(user, "templates", "update");
  const readOnly = isReadOnlyRole(user);
  const baseId = useId();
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

  const categoryOptions: SelectOption[] = [
    { value: "", label: t("templates.allCategories") },
    ...categories.map((cat) => ({ value: cat, label: cat })),
  ];

  const projectOptions: SelectOption[] = [
    { value: "", label: t("common.none") },
    ...projects.map((p) => ({ value: String(p.id), label: p.name })),
  ];

  const envOptions: SelectOption[] = [
    { value: "", label: t("common.none") },
    ...availEnvs.map((env) => ({ value: String(env.id), label: env.name })),
  ];

  const wireAppOptions: SelectOption[] = [
    { value: "", label: t("templates.noWire") },
    ...apps.map((a) => ({
      value: String(a.id),
      label: a.name,
      hint: a.domain || a.source,
    })),
  ];

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <p class="kicker">1-CLICK STACKS</p>
          <h1 class="page-title serif-title">{t("templates.title")}</h1>
          <p class="page-subtitle">{t("templates.subtitle")}</p>
        </div>
        {readOnly && (
          <div class="header-actions">
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          </div>
        )}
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
            <div style={{ flex: "1 1 190px" }}>
              <SelectMenu
                value={category}
                options={categoryOptions}
                onChange={setCategory}
                ariaLabel={t("templates.allCategories")}
                placeholder={t("templates.allCategories")}
                size="md"
                searchable={categoryOptions.length >= 8}
              />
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
            <div
              key={tpl.slug}
              class={`card${canDeploy ? " card-interactive" : ""} stack`}
              style={{ justifyContent: "space-between", borderRadius: "24px" }}
              onClick={
                canDeploy
                  ? (e) => {
                      const target = e.target as Element | null;
                      if (!target?.closest("button, a")) {
                        openModal(tpl);
                      }
                    }
                  : undefined
              }
            >
              <div>
                <div class="row-between" style={{ marginBottom: "8px", alignItems: "flex-start" }}>
                  <div>
                    {tpl.category && <p class="kicker" style={{ marginBottom: "4px" }}>{tpl.category}</p>}
                    <h3 class="serif-title" style={{ margin: 0, fontSize: "18.5px", lineHeight: 1.2 }}>
                      {tpl.name}
                    </h3>
                  </div>
                </div>
                <p class="muted" style={{ margin: "0 0 12px", fontSize: "13px", lineHeight: 1.5 }}>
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
              <div class="row-between" style={{ paddingTop: "10px", borderTop: "1px solid var(--border)" }}>
                <span class="mono muted" style={{ fontSize: "11.5px" }}>
                  {tpl.image || tpl.slug}
                </span>
                {canDeploy && (
                  <button type="button" class="btn btn-primary btn-sm" onClick={() => openModal(tpl)}>
                    <Icon name="rocket" size={13} />
                    <span>{t("templates.deployBtn")}</span>
                  </button>
                )}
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
            <label class="field-label" for={`${baseId}-service-name`}>
              {t("templates.serviceName")}
            </label>
            <input
              id={`${baseId}-service-name`}
              class="input mono"
              required
              value={serviceName}
              onInput={(e) => setServiceName((e.target as HTMLInputElement).value)}
            />
          </div>

          {projects.length > 0 && (
            <div class="grid-2">
              <div class="field">
                <label id={`${baseId}-proj-lbl`} class="field-label">
                  {t("apps.selectProject")}
                </label>
                <SelectMenu
                  id={`${baseId}-proj`}
                  value={projectId}
                  options={projectOptions}
                  onChange={(val) => {
                    setProjectId(val);
                    setEnvId("");
                  }}
                  ariaLabelledBy={`${baseId}-proj-lbl`}
                  searchable={projectOptions.length >= 8}
                />
              </div>
              <div class="field">
                <label id={`${baseId}-env-lbl`} class="field-label">
                  {t("apps.selectEnv")}
                </label>
                <SelectMenu
                  id={`${baseId}-env`}
                  value={envId}
                  options={envOptions}
                  disabled={!projectId}
                  onChange={setEnvId}
                  ariaLabelledBy={`${baseId}-env-lbl`}
                  searchable={envOptions.length >= 8}
                />
              </div>
            </div>
          )}

          <div class="field">
            <label class="field-label" for={`${baseId}-domain`}>
              {t("templates.domainOptional")}
            </label>
            <input
              id={`${baseId}-domain`}
              class="input mono"
              placeholder={t("appDomains.domainPlaceholder")}
              value={domain}
              onInput={(e) => setDomain((e.target as HTMLInputElement).value)}
            />
          </div>

          {apps.length > 0 && (
            <div class="field">
              <label id={`${baseId}-wire-lbl`} class="field-label">
                {t("templates.wireApp")}
              </label>
              <SelectMenu
                id={`${baseId}-wire`}
                value={wireAppId}
                options={wireAppOptions}
                onChange={setWireAppId}
                ariaLabelledBy={`${baseId}-wire-lbl`}
                searchable={wireAppOptions.length >= 8}
              />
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
