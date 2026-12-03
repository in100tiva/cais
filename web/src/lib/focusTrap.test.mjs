import assert from "node:assert/strict";
import { test } from "node:test";

import { proximoFoco } from "./focusTrap.ts";

test("Tab no último volta ao primeiro e Shift+Tab no primeiro vai ao último", () => {
  assert.equal(proximoFoco(3, 2, false), 0);
  assert.equal(proximoFoco(3, 0, true), 2);
});

test("no meio do diálogo o navegador segue sozinho", () => {
  assert.equal(proximoFoco(3, 1, false), null);
  assert.equal(proximoFoco(3, 1, true), null);
});

test("foco fora da lista entra pela ponta certa; diálogo sem campo não prende", () => {
  assert.equal(proximoFoco(3, -1, false), 0);
  assert.equal(proximoFoco(3, -1, true), 2);
  assert.equal(proximoFoco(0, -1, false), null);
});
