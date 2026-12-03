// Regras puras do fluxo "Importar repositório". Espelham as validações do backend
// (src/deploy.rs e src/gitfetch.rs) para o usuário ver o erro antes do POST;
// o backend continua sendo a fronteira de confiança.

export const TAMANHO_MAX_NOME_APP = 40;

export type ErroNomeApp = "vazio" | "tamanho" | "caracteres" | "hifen" | "duplicado";

/** Converte o nome do repositório em nome de app aceito pelo backend. */
export function normalizarNomeApp(bruto: string): string {
  return bruto
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, TAMANHO_MAX_NOME_APP)
    .replace(/-+$/g, "");
}

/** Mesmas regras de deploy::validate_name: a-z, 0-9 e hífen, até 40, sem hífen nas pontas. */
export function validarNomeApp(nome: string, existentes: readonly string[] = []): ErroNomeApp | null {
  if (nome.length === 0) return "vazio";
  if (nome.length > TAMANHO_MAX_NOME_APP) return "tamanho";
  if (!/^[a-z0-9-]+$/.test(nome)) return "caracteres";
  if (nome.startsWith("-") || nome.endsWith("-")) return "hifen";
  // Criar com nome existente faz upsert no backend e sobrescreve o app; o front barra antes.
  if (existentes.includes(nome)) return "duplicado";
  return null;
}

/** Mesmas regras de gitfetch::validate_ref_name (branch ou tag). */
export function refValida(ref: string): boolean {
  if (ref.length < 1 || ref.length > 200) return false;
  if (ref === "HEAD") return false;
  if (!/^[A-Za-z0-9]/.test(ref)) return false;
  if (!/^[A-Za-z0-9._/-]+$/.test(ref)) return false;
  if (ref.includes("..") || ref.includes("//")) return false;
  if (ref.endsWith(".") || ref.endsWith("/")) return false;
  return ref
    .split("/")
    .every((parte) => parte !== "" && !parte.startsWith(".") && !parte.endsWith(".lock"));
}

export interface LinhaEnv {
  chave: string;
  valor: string;
}

/**
 * Lê um texto no formato .env (KEY=VALUE por linha). Linhas vazias e comentários
 * são ignorados; "export " no começo e aspas em volta do valor são removidos.
 * Chave repetida: vale a última, como o próprio dotenv faz.
 */
export function parsearEnv(texto: string): { entradas: LinhaEnv[]; invalidas: number[] } {
  const mapa = new Map<string, string>();
  const invalidas: number[] = [];
  texto.split(/\r?\n/).forEach((bruta, indice) => {
    const linha = bruta.trim();
    if (linha === "" || linha.startsWith("#")) return;
    const semExport = linha.replace(/^export\s+/, "");
    const igual = semExport.indexOf("=");
    if (igual < 0) {
      invalidas.push(indice + 1);
      return;
    }
    const chave = semExport.slice(0, igual).trim();
    const cru = semExport.slice(igual + 1);
    const bruto = cru.trim();
    // Comentário no fim da linha sai; "#" colado ao texto ou dentro de aspas é parte do valor.
    const citado = /^(["'])(.*?)\1\s*(?:#.*)?$/.exec(bruto);
    const valor = citado ? citado[2] : cru.replace(/\s+#.*$/, "").trim();
    if (!chaveEnvValida(chave)) {
      invalidas.push(indice + 1);
      return;
    }
    mapa.set(chave, valor);
  });
  return {
    entradas: [...mapa.entries()].map(([chave, valor]) => ({ chave, valor })),
    invalidas,
  };
}

/** Mesma regra de env do backend: letra ou _ no início, depois alfanumérico ou _. */
export function chaveEnvValida(chave: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(chave);
}

const FRAMEWORKS_CONHECIDOS = new Set([
  "dockerfile",
  "next",
  "next-export",
  "vite",
  "node",
  "static",
  "astro",
  "nuxt",
  "vitepress",
  "bun",
  "railpack",
]);

/** Chave i18n do rótulo amigável do framework detectado pelo /detect. */
export function chaveRotuloFramework(kind: string): string {
  return FRAMEWORKS_CONHECIDOS.has(kind) ? `import.framework.${kind}` : "import.framework.unknown";
}

export type FaseDeploy = "fila" | "construindo" | "publicando" | "pronto" | "falhou" | "cancelado";

/**
 * Traduz status + stage do deployment para a etapa mostrada ao usuário.
 * Stage ausente ou desconhecido vira "fila", para não inventar progresso.
 */
export function faseDoDeploy(status: string, stage?: string | null): FaseDeploy {
  if (status === "succeeded" || stage === "succeeded") return "pronto";
  if (status === "failed" || stage === "failed") return "falhou";
  if (status === "cancelled" || stage === "cancelled") return "cancelado";
  switch (stage) {
    case "claimed":
    case "building":
      return "construindo";
    case "starting":
    case "live_switched":
    case "cleaning":
      return "publicando";
    default:
      return "fila";
  }
}

/** Status final: para de consultar o deployment. */
export function deployTerminal(status: string): boolean {
  return status === "succeeded" || status === "failed" || status === "cancelled";
}

/**
 * Instante em ms. O banco grava `AAAA-MM-DD HH:MM:SS` em UTC e sem fuso; o navegador leria como
 * hora local (no Brasil, 3 h de diferença). Esse formato vira UTC; ISO com fuso passa direto.
 */
export function instante(texto: string): number {
  const doBanco = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(texto);
  return Date.parse(doBanco ? `${texto.replace(" ", "T")}Z` : texto);
}

/** "há 3 dias", "ontem", "agora": usa Intl.RelativeTimeFormat no idioma da tela. */
export function tempoRelativo(iso: string, agoraMs: number, locale: string): string {
  const instante_ = instante(iso);
  if (Number.isNaN(instante_)) return "";
  const diffSeg = (instante_ - agoraMs) / 1000;
  const formato = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
  const unidades: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000],
    ["month", 2592000],
    ["week", 604800],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [unidade, segundos] of unidades) {
    if (Math.abs(diffSeg) >= segundos) return formato.format(Math.round(diffSeg / segundos), unidade);
  }
  return formato.format(Math.round(diffSeg), "second");
}

/**
 * Acha o repositório pedido na lista da busca. Casa o full_name inteiro sem diferenciar
 * maiúscula; devolve null se não achar, para a página nunca cair em outro repo.
 */
export function acharRepo<T extends { full_name: string }>(lista: readonly T[], fullName: string): T | null {
  const alvo = fullName.trim().toLowerCase();
  if (alvo === "") return null;
  return lista.find((repo) => repo.full_name.toLowerCase() === alvo) ?? null;
}

/** git_url do app a partir do full_name do repositório (sem barra final, como exige o backend). */
export function urlGitDoRepo(fullName: string): string {
  return `https://github.com/${fullName}`;
}

/**
 * Mesmas regras de buildplan::safe_subpath: vazio ou "." é a raiz; sem "/" no início,
 * sem "..", só letras, números, "-", "_", "." e "/" nos segmentos.
 */
export function dirRaizValido(dir: string): boolean {
  if (dir.trim().startsWith("/")) return false;
  const limpo = dir.trim().replace(/^\.\//, "").replace(/\/+$/, "");
  if (limpo === "" || limpo === ".") return true;
  if (limpo.length > 128 || limpo.includes("..")) return false;
  return limpo.split("/").every((seg) => seg !== "" && seg !== "." && /^[A-Za-z0-9._-]+$/.test(seg));
}
