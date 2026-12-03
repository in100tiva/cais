import assert from "node:assert/strict";
import { test } from "node:test";

import { abaDaUrl } from "./appTabs.ts";

const visao = { tab: "overview", section: "general" };

test("sem tab ou com tab inválido abre a visão geral", () => {
  assert.deepEqual(abaDaUrl("", true), visao);
  assert.deepEqual(abaDaUrl("?tab=", true), visao);
  assert.deepEqual(abaDaUrl("?tab=xyz", true), visao);
  assert.deepEqual(abaDaUrl("?tab=overview", true), visao);
});

test("deployments e o antigo tab=logs abrem a aba de deployments", () => {
  assert.deepEqual(abaDaUrl("?tab=deployments", true), { tab: "deployments", section: "general" });
  assert.deepEqual(abaDaUrl("?tab=logs", false), { tab: "deployments", section: "general" });
});

test("terminal só abre com permissão; sem ela cai na visão geral", () => {
  assert.deepEqual(abaDaUrl("?tab=terminal", true), { tab: "terminal", section: "general" });
  assert.deepEqual(abaDaUrl("?tab=terminal", false), visao);
});

test("settings aceita section válido e cai em general quando inválido ou ausente", () => {
  assert.deepEqual(abaDaUrl("?tab=settings&section=env", true), { tab: "settings", section: "env" });
  assert.deepEqual(abaDaUrl("?tab=settings&section=tasks", true), { tab: "settings", section: "tasks" });
  assert.deepEqual(abaDaUrl("?tab=settings&section=nada", true), { tab: "settings", section: "general" });
  assert.deepEqual(abaDaUrl("?tab=settings", true), { tab: "settings", section: "general" });
});

test("links antigos de configuração vão para settings com a seção de mesmo nome", () => {
  for (const secao of ["general", "env", "domains", "storage", "tasks"]) {
    assert.deepEqual(abaDaUrl(`?tab=${secao}`, true), { tab: "settings", section: secao });
  }
});
