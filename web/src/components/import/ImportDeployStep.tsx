import { useEffect, useRef, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, streamSse } from "../../api";
import { useI18n } from "../../i18n";
import { deployTerminal, faseDoDeploy, urlGitDoRepo, type FaseDeploy } from "../../lib/importRepo";
import type { AppView, Deployment, GitHubAppItem } from "../../types";
import { StatusBadge } from "../StatusBadge";
import type { PublishValues } from "./ImportConfigStep";
import type { RepoInfo } from "./ImportSearchStep";

const INTERVALO_POLL_MS = 2000;
const PRAZO_DEPLOY_MS = 15 * 60 * 1000;
const MAX_LINHAS_LOG = 500;

interface Erro {
  tipo: "criar" | "iniciar";
  mensagem: string;
}

interface Props {
  app: GitHubAppItem;
  repo: RepoInfo;
  values: PublishValues;
  onBack: () => void;
  onNavigate: (path: string) => void;
}

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function ImportDeployStep({ app, repo, values, onBack, onNavigate }: Props): JSX.Element {
  const { t } = useI18n();
  const iniciado = useRef(false);
  const [appId, setAppId] = useState<number | null>(null);
  const [erro, setErro] = useState<Erro | null>(null);
  const [deployId, setDeployId] = useState<number | null>(null);
  const [deploy, setDeploy] = useState<Deployment | null>(null);
  const [pollErro, setPollErro] = useState<string | null>(null);
  const [expirou, setExpirou] = useState(false);
  const [linhas, setLinhas] = useState<string[]>([]);
  const [logErro, setLogErro] = useState<string | null>(null);
  // undefined = ainda carregando; null = app sem domínio público.
  const [dominio, setDominio] = useState<string | null | undefined>(undefined);
  const [dominioErro, setDominioErro] = useState<string | null>(null);

  // Upsert por nome não enfileira deploy: criamos e disparamos uma única vez.
  useEffect(() => {
    if (iniciado.current) return;
    iniciado.current = true;
    const payload: Record<string, unknown> = {
      name: values.name,
      git_url: urlGitDoRepo(repo.full_name),
      git_ref: values.branch,
      auto_deploy: true,
      env: values.env,
      // O build só recebe build_env/build_secrets: sem isto NEXT_PUBLIC_* e VITE_* sairiam vazias.
      build_secrets: values.env,
      github_app_id: app.id,
    };
    if (values.rootDir !== null) payload.base_directory = values.rootDir;
    apiJson<AppView>("POST", "/api/apps", payload)
      .then((created) => {
        setAppId(created.id);
        return apiJson<{ deployment_id: number }>("POST", `/api/apps/${created.id}/deploy`)
          .then((r) => setDeployId(r.deployment_id))
          .catch((e: unknown) => setErro({ tipo: "iniciar", mensagem: mensagem(e) }));
      })
      .catch((e: unknown) => setErro({ tipo: "criar", mensagem: mensagem(e) }));
  }, []);

  useEffect(() => {
    if (deployId === null) return;
    const controller = new AbortController();
    const inicio = Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const consultar = () => {
      apiFetch<Deployment>(`/api/deployments/${deployId}`, { signal: controller.signal })
        .then((d) => {
          setDeploy(d);
          setPollErro(null);
          if (!deployTerminal(d.status)) agendar();
        })
        .catch((e: unknown) => {
          if (controller.signal.aborted) return;
          // Uma falha de rede não encerra o acompanhamento: o deploy continua no servidor.
          setPollErro(mensagem(e));
          agendar();
        });
    };
    const agendar = () => {
      if (Date.now() - inicio >= PRAZO_DEPLOY_MS) setExpirou(true);
      else timer = setTimeout(consultar, INTERVALO_POLL_MS);
    };
    consultar();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [deployId]);

  useEffect(() => {
    if (deployId === null) return;
    return streamSse(`/api/deployments/${deployId}/logs`, {
      onLine: (linha) => setLinhas((atuais) => [...atuais.slice(-(MAX_LINHAS_LOG - 1)), linha]),
      onError: (e) => setLogErro(e),
    });
  }, [deployId]);

  const sucesso = deploy?.status === "succeeded";
  const falhou = deploy?.status === "failed" || deploy?.status === "cancelled";

  useEffect(() => {
    if (!sucesso || appId === null) return;
    const controller = new AbortController();
    // O domínio automático mora na lista de domínios, não no campo antigo `domain` do app.
    Promise.all([
      apiFetch<AppView>(`/api/apps/${appId}`, { signal: controller.signal }),
      apiFetch<{ domain: string }[]>(`/api/apps/${appId}/domains`, { signal: controller.signal }),
    ])
      .then(([a, dominios]) => setDominio(a.domain ?? dominios[0]?.domain ?? null))
      .catch((e: unknown) => {
        if (!controller.signal.aborted) setDominioErro(mensagem(e));
      });
    return () => controller.abort();
  }, [sucesso, appId]);

  if (erro?.tipo === "criar") {
    return (
      <div class="stack">
        <div class="notice notice-err">{t("import.deploy.errorCreate", { error: erro.mensagem })}</div>
        <div>
          <button type="button" class="btn btn-sm" onClick={onBack}>
            {t("import.deploy.backToConfig")}
          </button>
        </div>
      </div>
    );
  }

  const fase: FaseDeploy = deploy ? faseDoDeploy(deploy.status, deploy.stage) : "fila";
  const tom = fase === "pronto" ? "ok" : falhou ? "err" : "accent";

  return (
    <div class="stack">
      {erro?.tipo === "iniciar" && (
        <div class="notice notice-err stack">
          <span>{t("import.deploy.errorStart", { error: erro.mensagem })}</span>
          <div>
            <button type="button" class="btn btn-sm" onClick={() => onNavigate(`/apps/${appId}`)}>
              {t("import.deploy.goPanel")}
            </button>
          </div>
        </div>
      )}

      {appId === null && erro === null && <p class="muted">{t("import.deploy.creating")}</p>}

      {appId !== null && erro === null && (
        <>
          <div class="row-between">
            <strong>{t("import.deploy.live")}</strong>
            <span aria-live="polite">
              <StatusBadge tone={tom} label={t(`import.deploy.stage.${fase}`)} />
            </span>
          </div>

          {pollErro && <div class="notice notice-err">{t("import.deploy.pollError", { error: pollErro })}</div>}

          {expirou && (
            <div class="notice notice-warn stack">
              <span>{t("import.deploy.timeout")}</span>
              <div>
                <button type="button" class="btn btn-sm" onClick={() => onNavigate(`/apps/${appId}`)}>
                  {t("import.deploy.goPanel")}
                </button>
              </div>
            </div>
          )}

          {sucesso && (
            <div class="notice notice-ok stack">
              <strong>{t("import.deploy.successTitle")}</strong>
              {dominio === null && <span>{t("import.deploy.noUrl")}</span>}
              {dominio && (
                <span>
                  {t("import.deploy.urlLabel")}: <span class="mono">{dominio}</span>
                </span>
              )}
              {dominioErro && <div class="notice notice-err">{t("import.deploy.pollError", { error: dominioErro })}</div>}
              <div class="row" style={{ gap: "8px" }}>
                {dominio ? (
                  <a class="btn btn-primary btn-sm" href={`https://${dominio}`} target="_blank" rel="noopener noreferrer">
                    {t("import.deploy.open")}
                  </a>
                ) : (
                  <button type="button" class="btn btn-primary btn-sm" disabled>
                    {t("import.deploy.open")}
                  </button>
                )}
                <button type="button" class="btn btn-sm" onClick={() => onNavigate(`/apps/${appId}`)}>
                  {t("import.deploy.goPanel")}
                </button>
              </div>
            </div>
          )}

          {falhou && (
            <div class="notice notice-err stack">
              <strong>{t("import.deploy.failTitle")}</strong>
              {deploy?.error && (
                <span>
                  {t("import.deploy.errorLabel")}: <span class="mono">{deploy.error}</span>
                </span>
              )}
              <div class="row" style={{ gap: "8px" }}>
                <button type="button" class="btn btn-sm" onClick={() => onNavigate(`/apps/${appId}?tab=deployments`)}>
                  {t("import.deploy.fullLog")}
                </button>
                <button type="button" class="btn btn-sm" onClick={onBack}>
                  {t("import.deploy.backToConfig")}
                </button>
              </div>
            </div>
          )}

          <div class="stack" style={{ gap: "6px" }}>
            <span class="muted" style={{ fontSize: "12px" }}>
              {t("import.deploy.logsTitle")}
            </span>
            {logErro && <div class="notice notice-err">{t("import.deploy.logsError", { error: logErro })}</div>}
            <pre class="terminal-surface mono" style={{ margin: 0, maxHeight: "320px", overflow: "auto", whiteSpace: "pre-wrap" }}>
              {linhas.length === 0 ? t("import.deploy.logsEmpty") : linhas.join("\n")}
            </pre>
          </div>
        </>
      )}
    </div>
  );
}
