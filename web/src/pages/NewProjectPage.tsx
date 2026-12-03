import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, extractArray } from "../api";
import { ImportSearchStep } from "../components/import/ImportSearchStep";
import { useI18n } from "../i18n";
import { hasPerm } from "../lib/rbac";
import type { GitHubAppItem, UserInfo } from "../types";

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function NewProjectPage({
  user,
  onNavigate,
}: {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const podeCriar = hasPerm(user, "apps", "create");
  const [apps, setApps] = useState<GitHubAppItem[] | null>(null);
  const [appsErro, setAppsErro] = useState<string | null>(null);

  useEffect(() => {
    if (!podeCriar) return;
    const controller = new AbortController();
    apiFetch<unknown>("/api/integrations/github/apps", { signal: controller.signal })
      .then((data) => setApps(extractArray<GitHubAppItem>(data, ["apps"])))
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setAppsErro(mensagem(e));
      });
    return () => controller.abort();
  }, [podeCriar]);

  if (!podeCriar) {
    return (
      <div class="stack screen-in">
        <div class="page-header">
          <div>
            <h1 class="page-title heading">{t("newProject.title")}</h1>
            <p class="page-subtitle">{t("newProject.subtitle")}</p>
          </div>
        </div>
        <div class="notice notice-warn">{t("newProject.noPermission")}</div>
      </div>
    );
  }

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <h1 class="page-title heading">{t("newProject.title")}</h1>
          <p class="page-subtitle">{t("newProject.subtitle")}</p>
        </div>
      </div>

      <div class="new-grid new-grid--origens">
        <section class="card stack">
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("newProject.importCard")}
          </h2>
          <ImportSearchStep
            app={apps?.[0] ?? null}
            appsLoading={apps === null && appsErro === null}
            appsError={appsErro}
            onSelect={(repo) => onNavigate(`/new/import?repo=${encodeURIComponent(repo.full_name)}`)}
            onConnect={() => onNavigate("/integrations")}
          />
        </section>

        <section class="card stack">
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("newProject.otherCard")}
          </h2>
          <div class="stack">
            <button type="button" class="new-origem" onClick={() => onNavigate("/new/manual")}>
              <span>{t("newProject.manualOption")}</span>
            </button>
            <button type="button" class="new-origem" onClick={() => onNavigate("/templates")}>
              <span>{t("newProject.templatesOption")}</span>
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
