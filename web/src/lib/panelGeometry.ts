/**
 * Cálculo puro de geometria e ancoragem para painéis suspensos (`SelectMenu`).
 *
 * Sem imports externos para permitir execução direta via `node --test` com
 * strip-types nativo do Node.js.
 */

/** Folga mínima entre o painel e as bordas da janela, em px. */
export const MARGEM_JANELA = 12;

/** Altura mínima garantida ao painel mesmo em janelas muito baixas. */
export const PISO = 132;

/** Largura mínima padrão de um painel suspenso, em px. */
export const LARGURA_MINIMA = 200;

export type LadoDoPainel = "baixo" | "cima";

export type AlinhamentoDoPainel = "inicio" | "fim";

export type PosicaoDoPainel = {
  /** Lado em que o painel abre em relação ao gatilho. */
  lado: LadoDoPainel;
  /** Altura máxima em px (menor valor entre o teto e o espaço disponível). */
  alturaMaxima: number;
};

export type Caixa = {
  topo: number;
  base: number;
  esquerda: number;
  direita: number;
};

export type AncoragemDoPainel = {
  /** Posição `left` em px. */
  esquerda: number;
  /** Largura final em px. */
  largura: number;
  /** Posição `top` em px quando abre para baixo (`null` quando sobe). */
  topo: number | null;
  /** Posição `bottom` em px quando abre para cima (`null` quando desce). */
  base: number | null;
};

/**
 * Decide o lado de abertura (`baixo` ou `cima`) e o teto de altura com base na
 * janela visível (`visualViewport`). Abre para baixo sempre que couber ou quando
 * o espaço inferior for maior ou igual ao superior.
 */
export function calcularPosicaoDoPainel({
  gatilho,
  janela,
  afastamento,
  teto,
  alturaDesejada,
  ladoFixado,
}: {
  gatilho: { topo: number; base: number };
  janela: { topo: number; altura: number };
  afastamento: number;
  teto: number;
  alturaDesejada: number;
  ladoFixado?: LadoDoPainel;
}): PosicaoDoPainel {
  const baseDaJanela = janela.topo + janela.altura;

  const espacoAbaixo = baseDaJanela - gatilho.base - afastamento - MARGEM_JANELA;
  const espacoAcima = gatilho.topo - janela.topo - afastamento - MARGEM_JANELA;

  const precisa = Math.min(teto, alturaDesejada);

  const lado: LadoDoPainel =
    ladoFixado ??
    (espacoAbaixo >= precisa || espacoAbaixo >= espacoAcima ? "baixo" : "cima");

  const disponivel = lado === "baixo" ? espacoAbaixo : espacoAcima;

  return {
    lado,
    alturaMaxima: Math.round(Math.max(PISO, Math.min(teto, disponivel))),
  };
}

/**
 * Verifica se dois retângulos possuem interseção com área positiva.
 * Bordas apenas tangentes retornam `false`.
 */
export function caixasSeCruzam(a: Caixa, b: Caixa): boolean {
  return (
    a.esquerda < b.direita &&
    a.direita > b.esquerda &&
    a.topo < b.base &&
    a.base > b.topo
  );
}

/**
 * Calcula `left`, `width` e `top`/`bottom` para painel `position: fixed`,
 * descontando eventual bloco de contenção detectado pela sonda e recortando
 * dentro das margens da janela de layout.
 */
export function calcularAncoragemDoPainel({
  gatilho,
  janela,
  referencia,
  afastamento,
  lado,
  alinhamento,
  larguraMinima = LARGURA_MINIMA,
  larguraFixa,
}: {
  gatilho: Caixa;
  janela: { largura: number; altura: number };
  referencia?: { esquerda: number; topo: number; base: number };
  afastamento: number;
  lado: LadoDoPainel;
  alinhamento: AlinhamentoDoPainel;
  larguraMinima?: number;
  larguraFixa?: number;
}): AncoragemDoPainel {
  const origem = referencia ?? {
    esquerda: 0,
    topo: 0,
    base: janela.altura,
  };

  const larguraDoGatilho = gatilho.direita - gatilho.esquerda;
  const cabeNaJanela = janela.largura - 2 * MARGEM_JANELA;

  const desejada = larguraFixa ?? Math.max(larguraDoGatilho, larguraMinima);

  const largura = Math.round(
    cabeNaJanela > 0 ? Math.min(desejada, cabeNaJanela) : desejada,
  );

  const preferida =
    alinhamento === "fim" ? gatilho.direita - largura : gatilho.esquerda;

  const limiteDireito = janela.largura - largura - MARGEM_JANELA;

  const esquerdaNaJanela = Math.min(
    Math.max(preferida, MARGEM_JANELA),
    Math.max(limiteDireito, MARGEM_JANELA),
  );

  return {
    esquerda: Math.round(esquerdaNaJanela - origem.esquerda),
    largura,
    topo:
      lado === "baixo"
        ? Math.round(gatilho.base + afastamento - origem.topo)
        : null,
    base:
      lado === "cima"
        ? Math.round(origem.base - gatilho.topo + afastamento)
        : null,
  };
}
