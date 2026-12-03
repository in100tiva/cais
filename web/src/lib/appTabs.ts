/** Abas da página do projeto. A URL (`?tab=` e `&section=`) define a aba inicial. */
export type AppTab = "overview" | "deployments" | "terminal" | "settings";
export type SettingsSection = "general" | "env" | "domains" | "storage" | "tasks";

export const SECOES: readonly SettingsSection[] = ["general", "env", "domains", "storage", "tasks"];

/**
 * Aba e seção a abrir. Links antigos (`tab=general|env|domains|storage|tasks|logs`)
 * continuam caindo na seção certa.
 */
export function abaDaUrl(
  search: string,
  podeTerminal: boolean,
): { tab: AppTab; section: SettingsSection } {
  const params = new URLSearchParams(search);
  const aba = params.get("tab");
  const secao = SECOES.find((s) => s === aba);
  if (aba === "deployments" || aba === "logs") return { tab: "deployments", section: "general" };
  if (aba === "terminal" && podeTerminal) return { tab: "terminal", section: "general" };
  if (aba === "settings") {
    const pedida = SECOES.find((s) => s === params.get("section"));
    return { tab: "settings", section: pedida ?? "general" };
  }
  if (secao) return { tab: "settings", section: secao };
  return { tab: "overview", section: "general" };
}
