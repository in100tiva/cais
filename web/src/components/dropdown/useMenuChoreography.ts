import type { JSX, RefObject } from "preact";
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type { LadoDoPainel } from "../../lib/panelGeometry";
import { usePanelPosition } from "./usePanelPosition";

export const PASSO_ITEM = 45;
export const DUR_ITEM = 300;
export const DUR_PAINEL = 240;
export const ATRASO_PAINEL = 200;
export const TETO_ESCALONADO = 8;

export type MenuState = "closed" | "open" | "closing";

function staggerDelay(position: number): number {
  return Math.min(position, TETO_ESCALONADO) * PASSO_ITEM;
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Controla abertura, entrada escalonada CSS, saída WAAPI colapsando a altura real
 * de cada item de fora para dentro e fechamento ao clicar fora do menu.
 */
export function useMenuChoreography({
  containerRef,
  triggerRef,
  probeRef,
  listRef,
  offset = 8,
  ceiling = 304,
  align = "start",
}: {
  containerRef: RefObject<HTMLElement>;
  triggerRef?: RefObject<HTMLElement>;
  probeRef?: RefObject<HTMLElement>;
  listRef?: RefObject<HTMLElement>;
  offset?: number;
  ceiling?: number;
  align?: "start" | "end";
}) {
  const [state, setState] = useState<MenuState>("closed");
  const panelRef = useRef<HTMLDivElement>(null);
  const noTriggerRef = useRef<HTMLElement>(null);

  const { lado, alturaMaxima, ancoragem } = usePanelPosition({
    triggerRef: triggerRef ?? noTriggerRef,
    panelRef,
    probeRef,
    open: state === "open" && triggerRef !== undefined,
    offset,
    ceiling,
    align,
  });

  const directionRef = useRef<LadoDoPainel>(lado);
  useEffect(() => {
    directionRef.current = lado;
  }, [lado]);

  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const animationsRef = useRef<Animation[]>([]);

  const mounted = state !== "closed";
  const open = state === "open";

  const finishClose = useCallback(() => {
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = null;
    animationsRef.current = [];
    setState("closed");
  }, []);

  const close = useCallback(
    (immediate = false) => {
      const panel = panelRef.current;
      if (
        immediate ||
        !panel ||
        prefersReducedMotion() ||
        typeof panel.animate !== "function"
      ) {
        finishClose();
        return;
      }

      const items = Array.from(
        (listRef?.current ?? panel).children,
      ) as HTMLElement[];
      const total = items.length;
      const last = Math.max(total - 1, 0);
      const isUp = directionRef.current === "cima";
      const sign = isUp ? 1 : -1;

      setState("closing");

      const itemAnims = items.map((item, i) => {
        const computed = getComputedStyle(item);
        item.style.overflow = "hidden";

        return item.animate(
          [
            {
              opacity: 1,
              maxHeight: `${item.offsetHeight}px`,
              paddingTop: computed.paddingTop,
              paddingBottom: computed.paddingBottom,
              transform: "translateY(0)",
            },
            { opacity: 0, offset: 0.5 },
            {
              opacity: 0,
              maxHeight: "0px",
              paddingTop: "0px",
              paddingBottom: "0px",
              transform: `translateY(${sign * 4}px)`,
            },
          ],
          {
            duration: DUR_ITEM,
            delay: staggerDelay(isUp ? i : total - 1 - i),
            easing: "cubic-bezier(0.65, 0, 0.35, 1)",
            fill: "forwards",
          },
        );
      });

      const panelAnim = panel.animate(
        [
          { opacity: 1, transform: "translateY(0) scale(1)" },
          { opacity: 0, transform: `translateY(${sign * 10}px) scale(0.965)` },
        ],
        {
          duration: DUR_PAINEL,
          delay: staggerDelay(last) + ATRASO_PAINEL,
          easing: "cubic-bezier(0.7, 0, 0.84, 0)",
          fill: "forwards",
        },
      );

      panelAnim.onfinish = finishClose;
      animationsRef.current = [...itemAnims, panelAnim];

      if (timerRef.current) clearTimeout(timerRef.current);
      timerRef.current = setTimeout(
        finishClose,
        staggerDelay(last) + ATRASO_PAINEL + DUR_PAINEL + 80,
      );
    },
    [finishClose, listRef],
  );

  const openMenu = useCallback(() => {
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = null;
    for (const anim of animationsRef.current) {
      anim.cancel();
    }
    animationsRef.current = [];
    setState("open");
  }, []);

  const toggle = useCallback(() => {
    if (state === "open") close();
    else openMenu();
  }, [state, close, openMenu]);

  useEffect(() => {
    if (!open) return;

    function onPointerDown(event: PointerEvent) {
      const target = event.target as Node | null;
      if (!target) {
        close();
        return;
      }
      if (containerRef.current?.contains(target)) return;
      if (panelRef.current?.contains(target)) return;
      close();
    }

    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [open, close, containerRef]);

  useEffect(() => {
    return () => {
      if (timerRef.current) clearTimeout(timerRef.current);
      for (const anim of animationsRef.current) {
        anim.cancel();
      }
    };
  }, []);

  const panelStyle: JSX.CSSProperties = {
    animation:
      state === "open"
        ? `${lado === "cima" ? "dd-in-cima" : "dd-in"} 420ms cubic-bezier(0.16, 1, 0.3, 1) both`
        : "none",
  };

  function itemStyle(index: number, total?: number): JSX.CSSProperties {
    const position =
      lado === "cima" && total !== undefined ? total - 1 - index : index;
    return {
      animation:
        state === "open"
          ? `${lado === "cima" ? "dd-item-in-cima" : "dd-item-in"} 380ms cubic-bezier(0.16, 1, 0.3, 1) both`
          : "none",
      animationDelay:
        state === "open" ? `${60 + staggerDelay(position)}ms` : "0ms",
    };
  }

  return {
    state,
    mounted,
    open,
    openMenu,
    close,
    toggle,
    panelRef,
    panelStyle,
    itemStyle,
    side: lado,
    maxHeight: alturaMaxima,
    anchor: ancoragem,
  };
}
