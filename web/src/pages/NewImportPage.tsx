import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, extractArray } from "../api";
import { ImportConfigStep, type ImportDraft, type PublishValues } from "../components/import/ImportConfigStep";
import { ImportDeployStep } from "../components/import/ImportDeployStep";
import type { RepoInfo } from "../components/import/ImportSearchStep";
import { Icon } from "../components/Icon";
import { useI18n } from "../i18n";
import { acharRepo, normalizarNomeApp } from "../lib/importRepo";
import { hasPerm } from "../lib/rbac";
import type { AppView, GitHubAppItem, UserInfo } from "../types";

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// Pedido na URL no formato dono/nome; qualquer outra coisa vira null e cai no erro da página.
function repoPedidoDaUrl(): string | null {
  const valor = new URLSearchParams(window.location.search).get("repo")?.trim() ?? "";
  return /^[^/\s]+\/[^/\s]+$/.test(valor) ? valor : null;
}

export function NewImportPage({
  user,
  onNavigate,
}: {
  user: UserInfo | null;
  onNavigate: (path: string) => void;
}): JSX.Element {
  const { t } = useI18n();
  const podeCriar = hasPerm(user, "apps", "create");
  const [pedido] = useState<string | null>(repoPedidoDaUrl);
  const [apps, setApps] = useState<GitHubAppItem[] | null>(null);
  const [appsErro, setAppsErro] = useState<string | null>(null);
  const [nomes, setNomes] = useState<string[] | null>(null);
  const [nomesErro, setNomesErro] = useState<string | null>(null);
  const [repo, setRepo] = useState<RepoInfo | null>(null);
  const [repoNaoAchou, setRepoNaoAchou] = useState(false);
  const [repoErro, setRepoErro] = useState<string | null>(null);
  const [draft, setDraft] = useState<ImportDraft>({ name: "", branch: "", rootDir: "", env: [], envOpen: false });
  const [valores, setValores] = useState<PublishValues | null>(null);

  useEffect(() => {
    if (!podeCriar) return;
    const controller = new AbortController();
    apiFetch<unknown>("/api/integrations/github/apps", { signal: controller.signal })
      .then((data) => setApps(extractArray<GitHubAppItem>(data, ["apps"])))
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setAppsErro(mensagem(e));
      });
    apiFetch<unknown>("/api/apps", { signal: controller.signal })
      .then((data) => setNomes(extractArray<AppView>(data, ["apps"]).map((a) => a.name)))
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setNomesErro(mensagem(e));
      });
    return () => controller.abort();
  }, [podeCriar]);

  // Primeiro app GitHub da lista, igual ao fluxo do modal que saiu.
  const app = apps?.[0] ?? null;
  const appId = app?.id ?? null;

  useEffect(() => {
    if (pedido === null || appId === null) return;
    const controller = new AbortController();
    // A API filtra por `full_name` contendo o termo: buscar `dono/nome` já traz o repo certo.
    apiFetch<unknown>(`/api/integrations/github/${appId}/repos?q=${encodeURIComponent(pedido)}`, {
      signal: controller.signal,
    })
      .then((data) => {
        const achado = acharRepo(extractArray<RepoInfo>(data, ["repos"]), pedido);
        if (achado === null) {
          setRepoNaoAchou(true);
          return;
        }
        setDraft({
          name: normalizarNomeApp(achado.name),
          branch: achado.default_branch,
          rootDir: "",
          env: [],
          envOpen: false,
        });
        setRepo(achado);
      })
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setRepoErro(mensagem(e));
      });
    return () => controller.abort();
  }, [appId, pedido]);

  const voltar = (
    <button type="button" class="btn btn-ghost btn-sm" onClick={() => onNavigate("/new")}>
      <Icon name="back" size={14} />
      <span>{t("common.back")}</span>
    </button>
  );

  if (!podeCriar) {
    return (
      <div class="stack screen-in">
        <div>{voltar}</div>
        <div class="notice notice-warn">{t("newProject.noPermission")}</div>
      </div>
    );
  }

  const carregandoApp = apps === null && appsErro === null;
  let erro: string | null = null;
  if (pedido === null) erro = t("newProject.repoMissing");
  else if (appsErro !== null) erro = t("import.search.error", { error: appsErro });
  else if (!carregandoApp && app === null) erro = t("import.search.noApp");
  else if (repoNaoAchou) erro = t("newProject.repoNotFound", { repo: pedido });
  else if (repoErro !== null) erro = t("import.search.error", { error: repoErro });

  let corpo: JSX.Element;
  if (erro !== null) {
    corpo = <div class="notice notice-err">{erro}</div>;
  } else if (repo === null || app === null) {
    corpo = <div class="muted">{t("import.search.loading")}</div>;
  } else {
    corpo = (
      <div class="new-grid new-grid--repo">
        <aside class="card stack" aria-label={t("newProject.repoCard")}>
          <strong class="mono">{repo.full_name}</strong>
          <div class="muted">
            {t("newProject.defaultBranch")}: <span class="mono">{repo.default_branch}</span>
          </div>
          {repo.private && <span class="badge">{t("import.search.private")}</span>}
          <a href={repo.html_url} target="_blank" rel="noopener noreferrer">
            {t("newProject.openOnGithub")}
          </a>
        </aside>
        <div class="stack">
          {valores === null ? (
            <ImportConfigStep
              app={app}
              repo={repo}
              draft={draft}
              onChange={(patch) => setDraft((d) => ({ ...d, ...patch }))}
              existingNames={nomes}
              namesError={nomesErro}
              onBack={() => onNavigate("/new")}
              onPublish={(v) => setValores(v)}
            />
          ) : (
            // simplificação: deploy não fica na URL; recarregar no meio volta à configuração, trocar quando existir a página do deployment (PR 4)
            <ImportDeployStep
              app={app}
              repo={repo}
              values={valores}
              onBack={() => setValores(null)}
              onNavigate={onNavigate}
            />
          )}
        </div>
      </div>
    );
  }

  return (
    <div class="stack screen-in">
      <div>{voltar}</div>
      <div class="page-header">
        <div>
          <h1 class="page-title heading">{t("newProject.title")}</h1>
        </div>
      </div>
      {corpo}
    </div>
  );
}
