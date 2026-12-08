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

/** GitHub de quem está logado (`GET .../me`). */
type Conexao =
  | { connected: false }
  | {
      connected: true;
      login: string;
      installations: { id: number; account_login: string; account_type: string }[];
      install_url: string;
    };

/** Volta do GitHub: `/new?github=connected|denied|error`. Lê uma vez e limpa a URL. */
function lerRetornoGithub(): string | null {
  const params = new URLSearchParams(window.location.search);
  const retorno = params.get("github");
  if (retorno !== null) {
    params.delete("github");
    const q = params.toString();
    window.history.replaceState(window.history.state, "", window.location.pathname + (q ? `?${q}` : ""));
  }
  return retorno;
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
  const [erro, setErro] = useState<string | null>(null);
  const [ativo, setAtivo] = useState(0);
  const [conexao, setConexao] = useState<Conexao | null>(null);
  const [conectando, setConectando] = useState(false);
  const [retorno] = useState(lerRetornoGithub);
  const appId = app?.id ?? null;
  const temConta = conexao?.connected === true && conexao.installations.length > 0;

  useEffect(() => {
    if (appId === null) return;
    const controller = new AbortController();
    setConexao(null);
    apiFetch<Conexao>(`/api/integrations/github/${appId}/me`, { signal: controller.signal })
      .then(setConexao)
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setErro(mensagem(e));
      });
    return () => controller.abort();
  }, [appId]);

  // O state do OAuth fica preso a um cookie desta aba: o GitHub tem de abrir aqui mesmo, não em outra aba.
  const conectar = () => {
    if (appId === null) return;
    setConectando(true);
    apiFetch<{ authorize_url: string }>(`/api/integrations/github/${appId}/connect`)
      .then((r) => window.location.assign(r.authorize_url))
      .catch((e: unknown) => {
        setConectando(false);
        setErro(mensagem(e));
      });
  };

  useEffect(() => {
    const timer = setTimeout(() => setBusca(query.trim()), ATRASO_BUSCA_MS);
    return () => clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    if (appId === null || !temConta) return;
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
        setRepos([]);
        // 409 `connect`: o GitHub da pessoa caiu (revogado ou vencido) desde que a tela abriu.
        if (e instanceof ApiHttpError && e.status === 409 && e.payload?.connect === true) {
          setConexao({ connected: false });
          return;
        }
        setErro(mensagem(e));
      })
      .finally(() => {
        if (!controller.signal.aborted) setCarregando(false);
      });
    return () => controller.abort();
  }, [appId, busca, temConta]);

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

  const avisoRetorno =
    retorno === "denied" || retorno === "error" ? (
      <div class="notice notice-warn">{t(retorno === "denied" ? "import.github.denied" : "import.github.error")}</div>
    ) : null;
  const avisoErro = erro && <div class="notice notice-err">{t("import.search.error", { error: erro })}</div>;

  if (conexao === null) {
    return (
      <div class="stack">
        {avisoErro ?? <p class="muted">{t("import.search.loading")}</p>}
      </div>
    );
  }
  if (!conexao.connected) {
    return (
      <div class="stack">
        {avisoRetorno}
        {avisoErro}
        <p class="muted">{t("import.github.connectDesc")}</p>
        <div>
          <button type="button" class="btn btn-primary btn-sm" onClick={conectar} disabled={conectando}>
            {t("import.github.connect")}
          </button>
        </div>
      </div>
    );
  }

  const contas = (
    <div class="row-between" style={{ flexWrap: "wrap", gap: "8px" }}>
      <div class="row" style={{ flexWrap: "wrap", gap: "6px" }}>
        <span>{t("import.github.connectedAs", { login: conexao.login })}</span>
        {conexao.installations.map((i) => (
          <StatusBadge key={i.id} tone="neutral" label={i.account_login} />
        ))}
      </div>
      <a class="btn btn-sm" href={conexao.install_url}>
        {t("import.github.addAccount")}
      </a>
    </div>
  );

  if (!temConta) {
    return (
      <div class="stack">
        {contas}
        <div class="notice notice-warn stack">
          <span>{t("import.search.install")}</span>
          <div>
            <a class="btn btn-sm btn-primary" href={conexao.install_url}>
              {t("import.search.installCta")}
            </a>
          </div>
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
      {contas}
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

      {avisoErro}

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
