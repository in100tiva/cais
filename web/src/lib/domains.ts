// Regras puras da aba de domínios. O backend (src/api.rs) continua sendo a fronteira de confiança.

export interface DnsRecord {
  type: string;
  name: string;
  value: string;
}

export interface DomainCheck {
  domain: string;
  dns: { ok: boolean; found: string[]; expected: DnsRecord[]; error?: string };
  tls: { ok: boolean; error?: string };
}

export type SituacaoDominio = "valido" | "emitindo" | "pendente";

/** Com o DNS certo e sem HTTPS ainda, o certificado está a caminho: ele é emitido no primeiro acesso. */
export function situacaoDoDominio(c: DomainCheck): SituacaoDominio {
  if (!c.dns.ok) return "pendente";
  return c.tls.ok ? "valido" : "emitindo";
}

/** Aceita o endereço colado do navegador: tira protocolo, caminho, porta e ponto final. */
export function limparDominio(bruto: string): string {
  return bruto
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, "")
    .replace(/[/?#].*$/, "")
    .replace(/:\d+$/, "")
    .replace(/\.$/, "");
}

// Mesma regra de `tls::valid_name` no backend: minúsculas, com ponto, sem curinga nem porta.
export function dominioValido(d: string): boolean {
  const rotulos = d.split(".");
  return (
    d.length <= 253 &&
    rotulos.length > 1 &&
    /[a-z]/.test(rotulos[rotulos.length - 1]) &&
    rotulos.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))
  );
}

// Mesma lista de `expected_records` no backend.
const SEGUNDO_NIVEL = new Set(
  "com net org gov edu co ac adv art blog dev app eco emp eng ind log med odo psi srv tur tv vet wiki".split(" "),
);

/** `www.exemplo.com` quando o domínio é a raiz da zona (`exemplo.com`, `exemplo.com.br`); senão, null. */
export function wwwDaRaiz(dominio: string): string | null {
  const rotulos = dominio.split(".");
  if (rotulos.some((r) => r === "")) return null;
  const [segundo, topo] = rotulos.slice(-2);
  const zona = rotulos.length >= 3 && topo.length === 2 && SEGUNDO_NIVEL.has(segundo) ? 3 : 2;
  return rotulos.length === zona ? `www.${dominio}` : null;
}
