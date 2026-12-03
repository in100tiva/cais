import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { ApiHttpError, apiFetch, extractArray } from "../../api";
import { useI18n } from "../../i18n";
import {
  chaveEnvValida,
  chaveRotuloFramework,
  dirRaizValido,
  normalizarNomeApp,
  parsearEnv,
  validarNomeApp,
  type ErroNomeApp,
} from "../../lib/importRepo";
import type { GitHubAppItem } from "../../types";
import { SelectMenu, type SelectOption } from "../dropdown/SelectMenu";
import { StatusBadge } from "../StatusBadge";
import type { RepoInfo } from "./ImportSearchStep";

const ATRASO_DETECT_MS = 400;

export interface LinhaEditavel {
  id: number;
  chave: string;
  valor: string;
}

export interface ImportDraft {
  name: string;
  branch: string;
  rootDir: string;
  env: LinhaEditavel[];
  envOpen: boolean;
}

export interface PublishValues {
  name: string;
  branch: string;
  rootDir: string | null;
  env: Record<string, string>;
}

interface BranchInfo {
  name: string;
  protected: boolean;
}

interface DetectResult {
  kind: string;
  port?: number | null;
  notes?: unknown;
}

type Detecao =
  | { estado: "parado" }
  | { estado: "carregando" }
  | { estado: "ok"; kind: string }
  | { estado: "semPlano" }
  | { estado: "instalar"; url: string }
  | { estado: "erro"; mensagem: string };

type CampoLinha = Partial<Pick<LinhaEditavel, "chave" | "valor">>;

const CHAVE_ERRO_NOME: Record<ErroNomeApp, string> = {
  vazio: "import.config.errEmpty",
  tamanho: "import.config.errTooLong",
  caracteres: "import.config.errChars",
  hifen: "import.config.errHyphen",
  duplicado: "import.config.errDuplicate",
};

let sequencia = 0;
function novaLinha(chave: string, valor: string): LinhaEditavel {
  sequencia += 1;
  return { id: sequencia, chave, valor };
}

/** Diretório como o backend espera: sem "./" inicial nem "/" final; vazio ou "." vira null (omite base_directory). */
export function dirParaEnvio(bruto: string): string | null {
  const limpo = bruto.trim().replace(/^\.\/+/, "").replace(/\/+$/, "");
  return limpo === "" || limpo === "." ? null : limpo;
}

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface Props {
  app: GitHubAppItem;
  repo: RepoInfo;
  draft: ImportDraft;
  onChange: (patch: Partial<ImportDraft>) => void;
  existingNames: readonly string[] | null;
  namesError: string | null;
  onBack: () => void;
  onPublish: (values: PublishValues) => void;
}

export function ImportConfigStep({
  app,
  repo,
  draft,
  onChange,
  existingNames,
  namesError,
  onBack,
  onPublish,
}: Props): JSX.Element {
  const { t } = useI18n();
  const [branches, setBranches] = useState<BranchInfo[]>([]);
  const [branchError, setBranchError] = useState<string | null>(null);
  const [detecao, setDeteccao] = useState<Detecao>({ estado: "parado" });
  const [tentativa, setTentativa] = useState(0);
  const [colar, setColar] = useState("");
  const [ignoradas, setIgnoradas] = useState<number[]>([]);

  const nomeFinal = normalizarNomeApp(draft.name);
  const erroNome = validarNomeApp(nomeFinal, existingNames ?? []);
  const dirEnvio = dirParaEnvio(draft.rootDir);
  const dirOk = dirRaizValido(draft.rootDir.trim());
  const envInvalido = draft.env.some((l) => l.chave.trim() !== "" && !chaveEnvValida(l.chave.trim()));

  useEffect(() => {
    const controller = new AbortController();
    setBranchError(null);
    apiFetch<unknown>(`/api/integrations/github/${app.id}/branches?repo=${encodeURIComponent(repo.full_name)}`, {
      signal: controller.signal,
    })
      .then((data) => setBranches(extractArray<BranchInfo>(data, ["branches"])))
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setBranchError(mensagem(e));
      });
    return () => controller.abort();
  }, [app.id, repo.full_name]);

  useEffect(() => {
    if (!dirOk || draft.branch === "") {
      setDeteccao({ estado: "parado" });
      return;
    }
    const controller = new AbortController();
    setDeteccao({ estado: "carregando" });
    const timer = setTimeout(() => {
      apiFetch<DetectResult>(`/api/integrations/github/${app.id}/detect`, {
        method: "POST",
        body: JSON.stringify({ repo: repo.full_name, ref: draft.branch, root_dir: dirEnvio }),
        signal: controller.signal,
      })
        .then((r) => setDeteccao({ estado: "ok", kind: r.kind }))
        .catch((e: unknown) => {
          if (controller.signal.aborted) return;
          if (e instanceof ApiHttpError && e.status === 422) {
            setDeteccao({ estado: "semPlano" });
            return;
          }
          const url = e instanceof ApiHttpError ? e.payload?.install_url : undefined;
          if (e instanceof ApiHttpError && e.status === 409 && typeof url === "string") {
            setDeteccao({ estado: "instalar", url });
            return;
          }
          setDeteccao({ estado: "erro", mensagem: mensagem(e) });
        });
    }, ATRASO_DETECT_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [app.id, repo.full_name, draft.branch, dirEnvio, dirOk, tentativa]);

  const opcoesBranch: SelectOption[] = branches.map((b) => ({ value: b.name, label: b.name }));
  if (draft.branch !== "" && !opcoesBranch.some((o) => o.value === draft.branch)) {
    opcoesBranch.unshift({ value: draft.branch, label: draft.branch });
  }

  const alterarLinha = (id: number, patch: CampoLinha) =>
    onChange({ env: draft.env.map((l) => (l.id === id ? { ...l, ...patch } : l)) });
  const removerLinha = (id: number) => onChange({ env: draft.env.filter((l) => l.id !== id) });
  const adicionarLinha = () => onChange({ env: [...draft.env, novaLinha("", "")], envOpen: true });

  const aplicarColar = () => {
    const { entradas, invalidas } = parsearEnv(colar);
    const linhas = [...draft.env];
    for (const e of entradas) {
      const idx = linhas.findIndex((l) => l.chave === e.chave);
      if (idx >= 0) linhas[idx] = { ...linhas[idx], valor: e.valor };
      else linhas.push(novaLinha(e.chave, e.valor));
    }
    onChange({ env: linhas, envOpen: true });
    setIgnoradas(invalidas);
    if (invalidas.length === 0) setColar("");
  };

  const podePublicar =
    existingNames !== null &&
    namesError === null &&
    erroNome === null &&
    draft.branch !== "" &&
    dirOk &&
    !envInvalido &&
    detecao.estado === "ok";

  const publicar = () => {
    const env: Record<string, string> = {};
    for (const l of draft.env) {
      const chave = l.chave.trim();
      if (chave !== "") env[chave] = l.valor;
    }
    onPublish({ name: nomeFinal, branch: draft.branch, rootDir: dirEnvio, env });
  };

  return (
    <div class="stack">
      <div class="field">
        <div class="field-label">{t("import.config.repo")}</div>
        <span class="mono">{repo.full_name}</span>
      </div>

      <div class="field">
        <label class="field-label" for="import-branch">
          {t("import.config.branch")}
        </label>
        <SelectMenu
          id="import-branch"
          value={draft.branch === "" ? null : draft.branch}
          options={opcoesBranch}
          placeholder={branches.length === 0 && branchError === null ? t("import.config.branchLoading") : undefined}
          onChange={(branch) => onChange({ branch })}
        />
        {branchError && <div class="notice notice-err">{t("import.config.branchError", { error: branchError })}</div>}
      </div>

      <div class="field">
        <label class="field-label" for="import-root">
          {t("import.config.rootDir")}
        </label>
        <input
          id="import-root"
          class="input mono"
          autoComplete="off"
          spellcheck={false}
          value={draft.rootDir}
          onInput={(e) => onChange({ rootDir: (e.currentTarget as HTMLInputElement).value })}
        />
        <span class="field-hint" role={dirOk ? undefined : "alert"}>
          {dirOk ? t("import.config.rootDirHint") : t("import.config.rootDirInvalid")}
        </span>
      </div>

      <div class="field">
        <label class="field-label" for="import-name">
          {t("import.config.name")}
        </label>
        <input
          id="import-name"
          class="input"
          autoComplete="off"
          value={draft.name}
          onInput={(e) => onChange({ name: (e.currentTarget as HTMLInputElement).value })}
          onBlur={() => onChange({ name: normalizarNomeApp(draft.name) })}
        />
        {namesError ? (
          <div class="notice notice-err">{namesError}</div>
        ) : existingNames === null ? (
          <span class="field-hint">{t("common.loading")}</span>
        ) : erroNome ? (
          <span class="field-hint" role="alert">
            {t(CHAVE_ERRO_NOME[erroNome])}
          </span>
        ) : (
          <span class="field-hint">{t("import.config.nameHint")}</span>
        )}
      </div>

      <div class="field">
        <div class="field-label">{t("import.config.framework")}</div>
        {detecao.estado === "carregando" && <p class="muted">{t("import.config.detecting")}</p>}
        {detecao.estado === "ok" && <StatusBadge tone="ok" label={t(chaveRotuloFramework(detecao.kind))} />}
        {detecao.estado === "semPlano" && (
          <div class="notice notice-warn stack">
            <span>{t("import.config.noPlan")}</span>
            <span class="muted">{t("import.config.noPlanHint")}</span>
          </div>
        )}
        {detecao.estado === "instalar" && (
          <div class="notice notice-warn stack">
            <span>{t("import.search.install")}</span>
            <div>
              <a class="btn btn-sm" href={detecao.url} target="_blank" rel="noopener noreferrer">
                {t("import.search.installCta")}
              </a>
            </div>
          </div>
        )}
        {detecao.estado === "erro" && (
          <div class="notice notice-err stack">
            <span>{t("import.config.detectError", { error: detecao.mensagem })}</span>
            <div>
              <button type="button" class="btn btn-sm" onClick={() => setTentativa((n) => n + 1)}>
                {t("common.refresh")}
              </button>
            </div>
          </div>
        )}
      </div>

      <div class="stack">
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          aria-expanded={draft.envOpen}
          onClick={() => onChange({ envOpen: !draft.envOpen })}
        >
          {t("import.config.env", { count: draft.env.length })}
        </button>
        {draft.envOpen && (
          <div class="stack">
            <p class="field-hint">{t("import.config.envHint")}</p>
            {draft.env.map((l) => {
              const chave = l.chave.trim();
              return (
                <div class="stack" key={l.id}>
                  <div class="row">
                    <input
                      class="input mono"
                      autoComplete="off"
                      spellcheck={false}
                      aria-label={t("import.config.envKey")}
                      placeholder={t("import.config.envKey")}
                      value={l.chave}
                      onInput={(e) => alterarLinha(l.id, { chave: (e.currentTarget as HTMLInputElement).value })}
                    />
                    <input
                      class="input mono"
                      type="password"
                      autoComplete="off"
                      aria-label={t("import.config.envValue")}
                      placeholder={t("import.config.envValue")}
                      value={l.valor}
                      onInput={(e) => alterarLinha(l.id, { valor: (e.currentTarget as HTMLInputElement).value })}
                    />
                    <button type="button" class="btn btn-ghost btn-sm" onClick={() => removerLinha(l.id)}>
                      {t("import.config.envRemove")}
                    </button>
                  </div>
                  {chave !== "" && !chaveEnvValida(chave) && (
                    <span class="field-hint" role="alert">
                      {t("import.config.envKeyInvalid")}
                    </span>
                  )}
                </div>
              );
            })}
            <div>
              <button type="button" class="btn btn-sm" onClick={adicionarLinha}>
                {t("import.config.envAdd")}
              </button>
            </div>
            <div class="field">
              <label class="field-label" for="import-env-paste">
                {t("import.config.envPaste")}
              </label>
              <textarea
                id="import-env-paste"
                class="input mono"
                rows={4}
                autoComplete="off"
                spellcheck={false}
                value={colar}
                onInput={(e) => setColar((e.currentTarget as HTMLTextAreaElement).value)}
              />
              <span class="field-hint">{t("import.config.envPasteHint")}</span>
              <div>
                <button type="button" class="btn btn-sm" disabled={colar.trim() === ""} onClick={aplicarColar}>
                  {t("import.config.envPasteApply")}
                </button>
              </div>
              {ignoradas.length > 0 && (
                <div class="notice notice-warn">{t("import.config.envIgnored", { lines: ignoradas.join(", ") })}</div>
              )}
            </div>
          </div>
        )}
      </div>

      <div class="row-between">
        <button type="button" class="btn" onClick={onBack}>
          {t("import.back")}
        </button>
        <button type="button" class="btn btn-primary" disabled={!podePublicar} onClick={publicar}>
          {t("import.config.deploy")}
        </button>
      </div>
    </div>
  );
}

