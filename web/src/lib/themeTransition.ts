/**
 * Transição circular de tema via View Transitions API com fallback estático.
 */

export const THEME_TRANSITION_ATTR = "data-theme-transition";

export type ThemeVariant = "light" | "dark";

function prefersReducedMotion(): boolean {
  return (
    typeof globalThis.matchMedia === "function" &&
    globalThis.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

let currentToken = 0;

/**
 * Executa a troca de tema expandindo um círculo a partir do botão acionador.
 * Mantém fallback imediato quando o navegador não suporta View Transitions,
 * quando `prefers-reduced-motion: reduce` está ativo ou quando `current === next`.
 */
export function toggleThemeCircular({
  origin,
  current,
  next,
  apply,
}: {
  origin: DOMRect | null;
  current: ThemeVariant;
  next: ThemeVariant;
  apply: () => void;
}): void {
  const root = document.documentElement;

  if (
    typeof document.startViewTransition !== "function" ||
    prefersReducedMotion() ||
    current === next
  ) {
    apply();
    return;
  }

  const cx = origin ? origin.left + origin.width / 2 : window.innerWidth / 2;
  const cy = origin ? origin.top + origin.height / 2 : window.innerHeight / 2;
  const radius = Math.hypot(
    Math.max(cx, window.innerWidth - cx),
    Math.max(cy, window.innerHeight - cy),
  );

  root.style.setProperty("--theme-x", `${cx}px`);
  root.style.setProperty("--theme-y", `${cy}px`);
  root.style.setProperty("--theme-r", `${radius}px`);
  root.setAttribute(THEME_TRANSITION_ATTR, "");

  const token = ++currentToken;

  const cleanup = () => {
    if (token !== currentToken) return;
    root.removeAttribute(THEME_TRANSITION_ATTR);
    root.style.removeProperty("--theme-x");
    root.style.removeProperty("--theme-y");
    root.style.removeProperty("--theme-r");
  };

  try {
    const transition = document.startViewTransition(async () => {
      apply();
      // Aguarda a fila de microtasks do Preact aplicar o novo DOM antes da captura.
      await Promise.resolve();
      await Promise.resolve();
      if (root.getAttribute("data-theme") !== next) {
        await new Promise<void>((resolve) => setTimeout(resolve, 0));
      }
    });
    transition.finished.then(cleanup, cleanup);
  } catch {
    cleanup();
    apply();
  }
}
