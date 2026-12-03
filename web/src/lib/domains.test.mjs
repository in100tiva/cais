import assert from "node:assert/strict";
import { test } from "node:test";

import { limparDominio, situacaoDoDominio, wwwDaRaiz } from "./domains.ts";

const check = (dns, tls) => ({ domain: "x.com", dns: { ok: dns, found: [], expected: [] }, tls: { ok: tls } });

test("situação: DNS errado é pendente mesmo com HTTPS respondendo em outro servidor", () => {
  assert.equal(situacaoDoDominio(check(false, true)), "pendente");
  assert.equal(situacaoDoDominio(check(true, false)), "emitindo");
  assert.equal(situacaoDoDominio(check(true, true)), "valido");
});

test("limparDominio aceita endereço colado", () => {
  assert.equal(limparDominio("  https://Loja.Exemplo.com.br:443/produtos?x=1 "), "loja.exemplo.com.br");
  assert.equal(limparDominio("exemplo.com."), "exemplo.com");
});

test("wwwDaRaiz só para a raiz da zona, inclusive .com.br", () => {
  assert.equal(wwwDaRaiz("exemplo.com"), "www.exemplo.com");
  assert.equal(wwwDaRaiz("exemplo.com.br"), "www.exemplo.com.br");
  assert.equal(wwwDaRaiz("app.exemplo.com"), null);
  assert.equal(wwwDaRaiz("www.exemplo.com.br"), null);
  assert.equal(wwwDaRaiz("exemplo"), null);
  assert.equal(wwwDaRaiz("exemplo."), null);
});
