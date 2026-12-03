/** Seletor do que recebe foco pelo Tab dentro de um diálogo. */
export const FOCAVEIS =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Para onde o Tab leva quando o foco está numa ponta do diálogo: Tab no último volta ao primeiro,
 * Shift+Tab no primeiro vai ao último. `atual = -1` é foco fora da lista. `null` = o navegador segue.
 */
export function proximoFoco(total: number, atual: number, voltando: boolean): number | null {
  if (total === 0) return null;
  if (voltando) return atual <= 0 ? total - 1 : null;
  return atual === -1 || atual >= total - 1 ? 0 : null;
}
