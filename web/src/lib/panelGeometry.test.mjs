import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  calcularAncoragemDoPainel,
  calcularPosicaoDoPainel,
  caixasSeCruzam,
  LARGURA_MINIMA,
  MARGEM_JANELA,
  PISO,
} from "./panelGeometry.ts";

const GATILHO = 42;
const AFASTAMENTO = 8;
const TETO = 304;
const LISTA_LONGA = 7 * 42 + 16;

function medir({
  topoDoGatilho,
  alturaDaJanela,
  alturaDesejada = LISTA_LONGA,
  topoDaJanela = 0,
  ladoFixado,
}) {
  return calcularPosicaoDoPainel({
    gatilho: { topo: topoDoGatilho, base: topoDoGatilho + GATILHO },
    janela: { topo: topoDaJanela, altura: alturaDaJanela },
    afastamento: AFASTAMENTO,
    teto: TETO,
    alturaDesejada,
    ladoFixado,
  });
}

describe("calcularPosicaoDoPainel", () => {
  it("desce e respeita o teto quando há folga suficiente", () => {
    const { lado, alturaMaxima } = medir({
      topoDoGatilho: 120,
      alturaDaJanela: 900,
    });

    assert.equal(lado, "baixo");
    assert.equal(alturaMaxima, TETO);
  });

  it("nunca ultrapassa a margem inferior da janela", () => {
    const alturaDaJanela = 500;
    const topoDoGatilho = 200;

    const { lado, alturaMaxima } = medir({ topoDoGatilho, alturaDaJanela });
    const baseDoPainel = topoDoGatilho + GATILHO + AFASTAMENTO + alturaMaxima;

    assert.equal(lado, "baixo");
    assert.ok(baseDoPainel <= alturaDaJanela - MARGEM_JANELA);
  });

  it("abre para cima quando não cabe abaixo e há mais espaço acima", () => {
    const { lado, alturaMaxima } = medir({
      topoDoGatilho: 620,
      alturaDaJanela: 740,
    });

    assert.equal(lado, "cima");
    assert.equal(alturaMaxima, TETO);
  });

  it("permanece abrindo para baixo quando a lista curta cabe abaixo", () => {
    const { lado } = medir({
      topoDoGatilho: 400,
      alturaDaJanela: 800,
      alturaDesejada: 140,
    });

    assert.equal(lado, "baixo");
  });

  it("prefere descer no empate exato de espaço", () => {
    const { lado } = medir({ topoDoGatilho: 379, alturaDaJanela: 800 });
    assert.equal(lado, "baixo");
  });

  it("respeita ladoFixado durante rolagem e ajusta apenas alturaMaxima", () => {
    const inicial = medir({
      topoDoGatilho: 620,
      alturaDaJanela: 740,
      ladoFixado: "cima",
    });
    assert.equal(inicial.lado, "cima");
    assert.equal(inicial.alturaMaxima, TETO);

    const rolado = medir({
      topoDoGatilho: 200,
      alturaDaJanela: 740,
      ladoFixado: "cima",
    });
    assert.equal(rolado.lado, "cima");
    assert.equal(rolado.alturaMaxima, 200 - AFASTAMENTO - MARGEM_JANELA);
  });

  it("garante o piso mínimo em janelas muito baixas", () => {
    const { alturaMaxima } = medir({ topoDoGatilho: 120, alturaDaJanela: 220 });
    assert.equal(alturaMaxima, PISO);
  });

  it("desconta o topo da faixa visível ao medir o espaço superior", () => {
    const { lado, alturaMaxima } = medir({
      topoDoGatilho: 420,
      alturaDaJanela: 400,
      topoDaJanela: 400,
    });

    assert.equal(lado, "baixo");
    assert.equal(alturaMaxima, TETO);
  });

  it("devolve altura inteira quando entradas têm decimais", () => {
    const { alturaMaxima } = medir({
      topoDoGatilho: 100.4,
      alturaDaJanela: 500.7,
    });
    assert.equal(alturaMaxima, Math.round(alturaMaxima));
  });
});

function ancorar({
  esquerdaDoGatilho,
  larguraDoGatilho,
  topoDoGatilho = 200,
  larguraDaJanela = 1280,
  alturaDaJanela = 900,
  lado = "baixo",
  alinhamento = "inicio",
  referencia,
  larguraFixa,
}) {
  return calcularAncoragemDoPainel({
    gatilho: {
      topo: topoDoGatilho,
      base: topoDoGatilho + GATILHO,
      esquerda: esquerdaDoGatilho,
      direita: esquerdaDoGatilho + larguraDoGatilho,
    },
    janela: { largura: larguraDaJanela, altura: alturaDaJanela },
    referencia,
    afastamento: AFASTAMENTO,
    lado,
    alinhamento,
    larguraFixa,
  });
}

describe("calcularAncoragemDoPainel", () => {
  it("acompanha a largura do gatilho quando maior que o mínimo", () => {
    const { largura, esquerda } = ancorar({
      esquerdaDoGatilho: 28,
      larguraDoGatilho: 380,
    });

    assert.equal(largura, 380);
    assert.equal(esquerda, 28);
  });

  it("respeita LARGURA_MINIMA para gatilhos estreitos", () => {
    const { largura } = ancorar({
      esquerdaDoGatilho: 40,
      larguraDoGatilho: 110,
    });

    assert.equal(largura, LARGURA_MINIMA);
  });

  it("alinha pela borda direita quando alinhamento = fim", () => {
    const { esquerda, largura } = ancorar({
      esquerdaDoGatilho: 1000,
      larguraDoGatilho: 110,
      alinhamento: "fim",
    });

    assert.equal(largura, LARGURA_MINIMA);
    assert.equal(esquerda + largura, 1110);
  });

  it("recorta dentro da margem direita da janela", () => {
    const larguraDaJanela = 1280;
    const { esquerda, largura } = ancorar({
      esquerdaDoGatilho: 1150,
      larguraDoGatilho: 110,
      larguraDaJanela,
    });

    assert.equal(largura, LARGURA_MINIMA);
    assert.equal(esquerda, larguraDaJanela - LARGURA_MINIMA - MARGEM_JANELA);
  });

  it("recorta dentro da margem esquerda quando alinhamento = fim estoura à esquerda", () => {
    const { esquerda, largura } = ancorar({
      esquerdaDoGatilho: 0,
      larguraDoGatilho: 40,
      alinhamento: "fim",
    });

    assert.equal(esquerda, MARGEM_JANELA);
    assert.equal(largura, LARGURA_MINIMA);
  });

  it("usa topo ao abrir para baixo e base ao abrir para cima", () => {
    const baixo = ancorar({
      esquerdaDoGatilho: 28,
      larguraDoGatilho: 300,
      topoDoGatilho: 200,
      alturaDaJanela: 900,
    });
    assert.equal(baixo.topo, 200 + GATILHO + AFASTAMENTO);
    assert.equal(baixo.base, null);

    const cima = ancorar({
      esquerdaDoGatilho: 28,
      larguraDoGatilho: 300,
      topoDoGatilho: 200,
      alturaDaJanela: 900,
      lado: "cima",
    });
    assert.equal(cima.base, 900 - 200 + AFASTAMENTO);
    assert.equal(cima.topo, null);
  });

  it("desconta o bloco de contenção quando referencia é informada", () => {
    const referencia = { esquerda: 100, topo: 50, base: 700 };
    const comBloco = ancorar({
      esquerdaDoGatilho: 200,
      larguraDoGatilho: 300,
      topoDoGatilho: 200,
      referencia,
    });

    assert.equal(comBloco.esquerda, 100);
    assert.equal(comBloco.topo, 200 + GATILHO + AFASTAMENTO - 50);
  });

  it("respeita larguraFixa e teto de janela estreita", () => {
    const estreita = ancorar({
      esquerdaDoGatilho: 16,
      larguraDoGatilho: 240,
      larguraDaJanela: 280,
      larguraFixa: 302,
    });

    assert.equal(estreita.largura, 280 - 2 * MARGEM_JANELA);
    assert.equal(estreita.esquerda, MARGEM_JANELA);
  });
});

describe("caixasSeCruzam", () => {
  const RECORTADOR = { topo: 100, base: 400, esquerda: 0, direita: 500 };

  it("detecta interseção dentro da faixa visível", () => {
    assert.equal(
      caixasSeCruzam({ topo: 200, base: 242, esquerda: 28, direita: 300 }, RECORTADOR),
      true,
    );
  });

  it("retorna false quando gatilho rola para fora da faixa", () => {
    assert.equal(
      caixasSeCruzam({ topo: 40, base: 82, esquerda: 28, direita: 300 }, RECORTADOR),
      false,
    );
  });

  it("retorna false quando apenas encosta na borda", () => {
    assert.equal(
      caixasSeCruzam({ topo: 58, base: 100, esquerda: 28, direita: 300 }, RECORTADOR),
      false,
    );
  });
});
