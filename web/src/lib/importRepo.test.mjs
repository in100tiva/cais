import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  acharRepo,
  chaveEnvValida,
  dirRaizValido,
  chaveRotuloFramework,
  deployTerminal,
  faseDoDeploy,
  instante,
  normalizarNomeApp,
  parsearEnv,
  refValida,
  tempoRelativo,
  urlGitDoRepo,
  validarNomeApp,
} from "./importRepo.ts";

describe("normalizarNomeApp", () => {
  it("baixa a caixa e troca o que não é a-z, 0-9 ou hífen", () => {
    assert.equal(normalizarNomeApp("Meu_Repo.JS"), "meu-repo-js");
  });

  it("colapsa hífens repetidos e tira das pontas", () => {
    assert.equal(normalizarNomeApp("--api__web--"), "api-web");
  });

  it("corta em 40 e não deixa hífen no fim do corte", () => {
    const bruto = "a".repeat(39) + "-bbbb";
    const nome = normalizarNomeApp(bruto);
    assert.ok(nome.length <= 40);
    assert.equal(nome, "a".repeat(39));
  });

  it("nome sem nada aproveitável vira vazio", () => {
    assert.equal(normalizarNomeApp("***"), "");
  });
});

describe("validarNomeApp", () => {
  it("aceita nome válido", () => {
    assert.equal(validarNomeApp("api-web-2"), null);
  });

  it("aponta vazio, tamanho, caractere e hífen na ponta", () => {
    assert.equal(validarNomeApp(""), "vazio");
    assert.equal(validarNomeApp("a".repeat(41)), "tamanho");
    assert.equal(validarNomeApp("Api"), "caracteres");
    assert.equal(validarNomeApp("api_web"), "caracteres");
    assert.equal(validarNomeApp("-api"), "hifen");
    assert.equal(validarNomeApp("api-"), "hifen");
  });

  it("bloqueia nome que já existe, para não sobrescrever o app (upsert por nome)", () => {
    assert.equal(validarNomeApp("api", ["api", "web"]), "duplicado");
    assert.equal(validarNomeApp("api", ["web"]), null);
  });
});

describe("refValida", () => {
  it("aceita branch comum e com barra", () => {
    assert.equal(refValida("main"), true);
    assert.equal(refValida("feat/import-ui"), true);
    assert.equal(refValida("release-1.2_x"), true);
  });

  it("rejeita HEAD, começo inválido e padrões que o git recusa", () => {
    assert.equal(refValida("HEAD"), false);
    assert.equal(refValida(""), false);
    assert.equal(refValida(".main"), false);
    assert.equal(refValida("-main"), false);
    assert.equal(refValida("a..b"), false);
    assert.equal(refValida("a//b"), false);
    assert.equal(refValida("a/"), false);
    assert.equal(refValida("a."), false);
    assert.equal(refValida("a/.b"), false);
    assert.equal(refValida("a.lock"), false);
    assert.equal(refValida("a/b.lock/c"), false);
    assert.equal(refValida("a b"), false);
    assert.equal(refValida("a".repeat(201)), false);
  });
});

describe("parsearEnv", () => {
  it("comentário no fim da linha não entra no valor", () => {
    const { entradas } = parsearEnv(`A=1 # um\nB="x # y" # dois\nC=senha#forte\nD='it"s'\nE=\nF= # vazio\nG=#fff`);
    assert.deepEqual(entradas.map((e) => e.valor), ["1", "x # y", "senha#forte", 'it"s', "", "", "#fff"]);
  });

  it("lê KEY=VALUE, ignora vazio e comentário, remove export e aspas", () => {
    const texto = [
      "# comentário",
      "",
      "export DATABASE_URL=postgres://x",
      'SECRET="abc def"',
      "NOME='valor'",
      "VAZIO=",
    ].join("\n");
    const r = parsearEnv(texto);
    assert.deepEqual(r.invalidas, []);
    assert.deepEqual(r.entradas, [
      { chave: "DATABASE_URL", valor: "postgres://x" },
      { chave: "SECRET", valor: "abc def" },
      { chave: "NOME", valor: "valor" },
      { chave: "VAZIO", valor: "" },
    ]);
  });

  it("marca linha sem igual e chave inválida pelo número da linha", () => {
    const r = parsearEnv("OK=1\nsem igual\n9X=2\n_ok=3");
    assert.deepEqual(r.invalidas, [2, 3]);
    assert.deepEqual(
      r.entradas.map((e) => e.chave),
      ["OK", "_ok"],
    );
  });

  it("chave repetida fica com a última ocorrência", () => {
    const r = parsearEnv("A=1\nB=2\nA=3");
    assert.deepEqual(r.entradas, [
      { chave: "A", valor: "3" },
      { chave: "B", valor: "2" },
    ]);
  });

  it("aceita CRLF", () => {
    const r = parsearEnv("A=1\r\nB=2\r\n");
    assert.equal(r.entradas.length, 2);
  });
});

describe("chaveEnvValida", () => {
  it("segue a regra do backend", () => {
    assert.equal(chaveEnvValida("_X1"), true);
    assert.equal(chaveEnvValida("1X"), false);
    assert.equal(chaveEnvValida("A-B"), false);
  });
});

describe("chaveRotuloFramework", () => {
  it("mapeia kinds conhecidos e cai em unknown para o resto", () => {
    assert.equal(chaveRotuloFramework("next"), "import.framework.next");
    assert.equal(chaveRotuloFramework("dockerfile"), "import.framework.dockerfile");
    assert.equal(chaveRotuloFramework("qualquer-coisa"), "import.framework.unknown");
  });
});

describe("faseDoDeploy", () => {
  it("segue o stage do pipeline", () => {
    assert.equal(faseDoDeploy("queued", "queued"), "fila");
    assert.equal(faseDoDeploy("running", "claimed"), "construindo");
    assert.equal(faseDoDeploy("running", "building"), "construindo");
    assert.equal(faseDoDeploy("running", "starting"), "publicando");
    assert.equal(faseDoDeploy("running", "live_switched"), "publicando");
    assert.equal(faseDoDeploy("running", "cleaning"), "publicando");
  });

  it("status terminal manda sobre o stage", () => {
    assert.equal(faseDoDeploy("succeeded", "succeeded"), "pronto");
    assert.equal(faseDoDeploy("failed", "building"), "falhou");
    assert.equal(faseDoDeploy("cancelled", null), "cancelado");
  });

  it("stage ausente ou desconhecido vira fila, sem inventar progresso", () => {
    assert.equal(faseDoDeploy("queued", undefined), "fila");
    assert.equal(faseDoDeploy("running", "novo_estagio"), "fila");
  });

  it("deployTerminal só para status finais", () => {
    assert.equal(deployTerminal("succeeded"), true);
    assert.equal(deployTerminal("failed"), true);
    assert.equal(deployTerminal("cancelled"), true);
    assert.equal(deployTerminal("running"), false);
    assert.equal(deployTerminal("queued"), false);
  });
});

describe("tempoRelativo", () => {
  const agora = Date.parse("2026-12-02T12:00:00Z");

  it("usa Intl com numeric auto no idioma pedido", () => {
    assert.equal(tempoRelativo("2026-12-02T12:00:00Z", agora, "en"), "now");
    assert.equal(tempoRelativo("2026-12-01T12:00:00Z", agora, "en"), "yesterday");
    assert.equal(tempoRelativo("2026-11-29T12:00:00Z", agora, "en"), "3 days ago");
    assert.equal(tempoRelativo("2026-11-29T12:00:00Z", agora, "pt-BR"), "há 3 dias");
  });

  it("data inválida vira string vazia, sem NaN na tela", () => {
    assert.equal(tempoRelativo("nao-e-data", agora, "pt-BR"), "");
  });
});

describe("urlGitDoRepo", () => {
  it("monta https sem barra final", () => {
    assert.equal(urlGitDoRepo("dono/repo"), "https://github.com/dono/repo");
  });
});

describe("dirRaizValido", () => {
  it("aceita raiz vazia e caminho relativo simples", () => {
    assert.equal(dirRaizValido(""), true);
    assert.equal(dirRaizValido("."), true);
    assert.equal(dirRaizValido("./apps/web/"), true);
    assert.equal(dirRaizValido("packages/api_v2"), true);
  });

  it("rejeita barra inicial, .. e caracteres fora da lista", () => {
    assert.equal(dirRaizValido("/etc"), false);
    assert.equal(dirRaizValido("/"), false);
    assert.equal(dirRaizValido("///"), false);
    assert.equal(dirRaizValido("a/../b"), false);
    assert.equal(dirRaizValido("a//b"), false);
    assert.equal(dirRaizValido("a b"), false);
    assert.equal(dirRaizValido("a".repeat(129)), false);
  });
});

describe("acharRepo", () => {
  const lista = [
    { full_name: "dono/api", name: "api" },
    { full_name: "Dono/Web", name: "Web" },
  ];

  it("casa o full_name exato", () => {
    assert.equal(acharRepo(lista, "dono/api"), lista[0]);
  });

  it("ignora diferença de maiúscula e minúscula", () => {
    assert.equal(acharRepo(lista, "dono/web"), lista[1]);
    assert.equal(acharRepo(lista, "DONO/WEB"), lista[1]);
  });

  it("não casa por prefixo nem por nome curto", () => {
    assert.equal(acharRepo(lista, "dono/ap"), null);
    assert.equal(acharRepo(lista, "api"), null);
  });

  it("devolve null se não achar, com lista vazia ou pedido vazio", () => {
    assert.equal(acharRepo(lista, "outro/repo"), null);
    assert.equal(acharRepo([], "dono/api"), null);
    assert.equal(acharRepo(lista, "  "), null);
  });
});

describe("instante", () => {
  it("data do banco sem fuso é UTC; ISO com fuso passa direto", () => {
    assert.equal(instante("2026-12-03 13:37:28"), Date.UTC(2026, 11, 3, 13, 37, 28));
    assert.equal(instante("2026-12-03T13:37:28Z"), Date.UTC(2026, 11, 3, 13, 37, 28));
    assert.equal(instante("2026-12-03T10:37:28-03:00"), Date.UTC(2026, 11, 3, 13, 37, 28));
    assert.ok(Number.isNaN(instante("ontem")));
  });
});
