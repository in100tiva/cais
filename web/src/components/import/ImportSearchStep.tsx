import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { ApiHttpError, apiFetch, extractArray } from "../../api";
import { useI18n } from "../../i18n";
import { tempoRelativo } from "../../lib/importRepo";
import type { GitHubAppItem } from "../../types";
import { StatusBadge } from "../StatusBadge";

export interface RepoInfo {
  full_name: string;
  name: string;
  owner: string;
  private: boolean;
  default_branch: string;
  html_url: string;
  pushed_at: string | null;
}

const ATRASO_BUSCA_MS = 300;

interface Erro {
  message: string;
  installUrl: string | null;
}

interface Props {
  app: GitHubAppItem | null;
  appsLoading: boolean;
  appsError: string | null;
  onSelect: (repo: RepoInfo) => void;
  onConnect: () => void;
}

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function ImportSearchStep({ app, appsLoading, appsError, onSelect, onConnect }: Props): JSX.Element {
  const { t, locale } = useI18n();
  const [query, setQuery] = useState("");
  const [busca, setBusca] = useState("");
  const [repos, setRepos] = useState<RepoInfo[]>([]);
  const [carregando, setCarregando] = useState(false);
  const [erro, setErro] = useState<Erro | null>(null);
  const [ativo, setAtivo] = useState(0);
  const appId = app?.id ?? null;

  useEffect(() => {
    const timer = setTimeout(() => setBusca(query.trim()), ATRASO_BUSCA_MS);
    return () => clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    if (appId === null) return;
    const controller = new AbortController();
    setCarregando(true);
    setErro(null);
    apiFetch<unknown>(`/api/integrations/github/${appId}/repos?q=${encodeURIComponent(busca)}`, {
      signal: controller.signal,
    })
      .then((data) => {
        setRepos(extractArray<RepoInfo>(data, ["repos"]));
        setAtivo(0);
      })
      .catch((e: unknown) => {
        if (controller.signal.aborted) return;
        const installUrl = e instanceof ApiHttpError ? e.payload?.install_url : undefined;
        setRepos([]);
        setErro({ message: mensagem(e), installUrl: typeof installUrl === "string" ? installUrl : null });
      })
      .finally(() => {
        if (!controller.signal.aborted) setCarregando(false);
      });
    return () => controller.abort();
  }, [appId, busca]);

  if (appsLoading) return <p class="muted">{t("import.search.loading")}</p>;
  if (appsError) return <div class="notice notice-err">{t("import.search.error", { error: appsError })}</div>;
  if (app === null) {
    return (
      <div class="stack">
        <p class="muted">{t("import.search.noApp")}</p>
        <div>
          <button type="button" class="btn btn-primary btn-sm" onClick={onConnect}>
            {t("import.search.noAppCta")}
          </button>
        </div>
      </div>
    );
  }

  const onKeyDown = (e: KeyboardEvent) => {
    if (carregando || repos.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setAtivo((i) => Math.min(i + 1, repos.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setAtivo((i) => Math.max(i - 1, 0));
    } else if (e.key === "Enter") {
      const escolhido = repos[ativo];
      if (escolhido) {
        e.preventDefault();
        onSelect(escolhido);
      }
    }
  };

  return (
    <div class="stack">
      <div class="field">
        <label class="field-label" for="import-repo-search">
          {t("import.search.label")}
        </label>
        <input
          id="import-repo-search"
          class="input"
          type="search"
          autoComplete="off"
          placeholder={t("import.search.placeholder")}
          value={query}
          onInput={(e) => setQuery((e.currentTarget as HTMLInputElement).value)}
          onKeyDown={onKeyDown}
        />
      </div>

      {erro &&
        (erro.installUrl ? (
          <div class="notice notice-warn stack">
            <span>{t("import.search.install")}</span>
            <div>
              <a class="btn btn-sm" href={erro.installUrl} target="_blank" rel="noopener noreferrer">
                {t("import.search.installCta")}
              </a>
            </div>
          </div>
        ) : (
          <div class="notice notice-err">{t("import.search.error", { error: erro.message })}</div>
        ))}

      {carregando ? (
        <p class="muted">{t("import.search.loading")}</p>
      ) : erro ? null : repos.length === 0 ? (
        <div>
          <p>{t("import.search.empty")}</p>
          <p class="muted">{t("import.search.emptyDesc")}</p>
        </div>
      ) : (
        <ul
          id="import-repo-list"
          role="listbox"
          aria-label={t("import.search.listLabel")}
          class="stack"
          style={{ listStyle: "none", padding: 0, margin: 0, gap: "6px", maxHeight: "320px", overflowY: "auto" }}
        >
          {repos.map((repo, i) => (
            <li
              key={repo.full_name}
              role="option"
              aria-selected={i === ativo ? "true" : "false"}
              class="card"
              onMouseEnter={() => setAtivo(i)}
            >
              <div class="row-between">
                <div style={{ minWidth: 0 }}>
                  <div>
                    <strong>{repo.name}</strong> <span class="muted">{repo.full_name}</span>
                  </div>
                  <div class="row muted" style={{ fontSize: "12px", gap: "8px" }}>
                    {repo.private && <StatusBadge tone="neutral" label={t("import.search.private")} />}
                    {repo.pushed_at && (
                      <span>
                        {t("import.search.updated", { when: tempoRelativo(repo.pushed_at, Date.now(), locale) })}
                      </span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  class={i === ativo ? "btn btn-primary btn-sm" : "btn btn-sm"}
                  onClick={() => onSelect(repo)}
                >
                  {t("import.search.import")}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <p class="muted" style={{ fontSize: "12px" }}>
        {t("import.search.hint")}
      </p>
    </div>
  );
}
