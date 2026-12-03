import { useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, extractArray } from "../../api";
import { useI18n } from "../../i18n";
import { normalizarNomeApp } from "../../lib/importRepo";
import type { AppView, GitHubAppItem } from "../../types";
import { Modal } from "../Modal";
import { ImportConfigStep, type ImportDraft, type PublishValues } from "./ImportConfigStep";
import { ImportDeployStep } from "./ImportDeployStep";
import { ImportSearchStep, type RepoInfo } from "./ImportSearchStep";

type Passo = "search" | "config" | "deploy";

const PASSOS: readonly Passo[] = ["search", "config", "deploy"];

interface Props {
  open: boolean;
  onClose: () => void;
  onNavigate: (path: string) => void;
  onManual: () => void;
}

function mensagem(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function ImportAppModal({ open, onClose, onNavigate, onManual }: Props): JSX.Element {
  const { t } = useI18n();
  return (
    <Modal open={open} title={t("import.title")} onClose={onClose}>
      <ImportFlow onClose={onClose} onNavigate={onNavigate} onManual={onManual} />
    </Modal>
  );
}

// Montado só com o modal aberto: cada abertura começa do zero.
function ImportFlow({ onClose, onNavigate, onManual }: Omit<Props, "open">): JSX.Element {
  const { t } = useI18n();
  const [passo, setPasso] = useState<Passo>("search");
  const [apps, setApps] = useState<GitHubAppItem[] | null>(null);
  const [appsErro, setAppsErro] = useState<string | null>(null);
  const [nomes, setNomes] = useState<string[] | null>(null);
  const [nomesErro, setNomesErro] = useState<string | null>(null);
  const [repo, setRepo] = useState<RepoInfo | null>(null);
  const [draft, setDraft] = useState<ImportDraft>({ name: "", branch: "", rootDir: "", env: [], envOpen: false });
  const [valores, setValores] = useState<PublishValues | null>(null);

  useEffect(() => {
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
  }, []);

  // Primeiro app GitHub da lista; com mais de um, a escolha de qual usar fica para depois.
  const app = apps?.[0] ?? null;

  return (
    <div class="stack">
      <ol class="row muted" style={{ listStyle: "none", padding: 0, margin: 0, gap: "12px", fontSize: "12px" }}>
        {PASSOS.map((p, i) => (
          <li key={p} aria-current={p === passo ? "step" : undefined} style={{ fontWeight: p === passo ? 600 : 400 }}>
            {i + 1}. {t(`import.step.${p}`)}
          </li>
        ))}
      </ol>

      {passo === "search" && (
        <ImportSearchStep
          app={app}
          appsLoading={apps === null && appsErro === null}
          appsError={appsErro}
          onSelect={(escolhido) => {
            setRepo(escolhido);
            setDraft({
              name: normalizarNomeApp(escolhido.name),
              branch: escolhido.default_branch,
              rootDir: "",
              env: [],
              envOpen: false,
            });
            setPasso("config");
          }}
          onConnect={() => {
            onClose();
            onNavigate("/integrations");
          }}
        />
      )}

      {passo === "config" && repo && app && (
        <ImportConfigStep
          app={app}
          repo={repo}
          draft={draft}
          onChange={(patch) => setDraft((d) => ({ ...d, ...patch }))}
          existingNames={nomes}
          namesError={nomesErro}
          onBack={() => setPasso("search")}
          onPublish={(v) => {
            setValores(v);
            setPasso("deploy");
          }}
        />
      )}

      {passo === "deploy" && repo && app && valores && (
        <ImportDeployStep
          app={app}
          repo={repo}
          values={valores}
          onBack={() => setPasso("config")}
          onNavigate={onNavigate}
        />
      )}

      {passo !== "deploy" && (
        <div>
          <button type="button" class="btn btn-ghost btn-sm" onClick={onManual}>
            {t("import.manualLink")}
          </button>
        </div>
      )}
    </div>
  );
}
