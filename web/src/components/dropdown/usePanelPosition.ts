import type { RefObject } from "preact";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import {
  type AlinhamentoDoPainel,
  type AncoragemDoPainel,
  type Caixa,
  calcularAncoragemDoPainel,
  calcularPosicaoDoPainel,
  caixasSeCruzam,
  type LadoDoPainel,
  type PosicaoDoPainel,
} from "../../lib/panelGeometry";

const useIsomorphicLayoutEffect =
  typeof window === "undefined" ? useEffect : useLayoutEffect;

const CLIP_OVERFLOW = /^(auto|scroll|hidden|clip)$/;

function readProbeReference(probe: HTMLElement) {
  const box = probe.getBoundingClientRect();
  return { esquerda: box.left, topo: box.top, base: box.bottom };
}

function boxOf(el: HTMLElement): Caixa {
  const r = el.getBoundingClientRect();
  return {
    topo: r.top,
    base: r.bottom,
    esquerda: r.left,
    direita: r.right,
  };
}

function findClipper(trigger: HTMLElement): HTMLElement | null {
  for (let node = trigger.parentElement; node; node = node.parentElement) {
    const style = getComputedStyle(node);
    if (CLIP_OVERFLOW.test(style.overflowX) || CLIP_OVERFLOW.test(style.overflowY)) {
      return node;
    }
  }
  return null;
}

function sameAnchor(a: AncoragemDoPainel | null, b: AncoragemDoPainel | null): boolean {
  if (a === null || b === null) return a === b;
  return (
    a.esquerda === b.esquerda &&
    a.largura === b.largura &&
    a.topo === b.topo &&
    a.base === b.base
  );
}

export type PanelMeasure = PosicaoDoPainel & {
  ancoragem: AncoragemDoPainel | null;
};

/**
 * Mede o retângulo do gatilho contra a janela visível e acompanha rolagem/resize
 * para ancorar painéis `position: fixed` sem recorte de ancestrais.
 */
export function usePanelPosition({
  triggerRef,
  panelRef,
  probeRef,
  open,
  offset,
  ceiling,
  align = "start",
  fixedWidth,
}: {
  triggerRef: RefObject<HTMLElement>;
  panelRef: RefObject<HTMLElement>;
  probeRef?: RefObject<HTMLElement>;
  open: boolean;
  offset: number;
  ceiling: number;
  align?: "start" | "end";
  fixedWidth?: number;
}): PanelMeasure {
  const [measure, setMeasure] = useState<PanelMeasure>({
    lado: "baixo",
    alturaMaxima: ceiling,
    ancoragem: null,
  });

  const sideRef = useRef<LadoDoPainel | null>(null);
  const clipperRef = useRef<HTMLElement | null>(null);
  const maxNaturalHeightRef = useRef(0);

  const alignment: AlinhamentoDoPainel = align === "end" ? "fim" : "inicio";

  const measurePanel = useCallback(
    (reevaluateSide: boolean) => {
      const trigger = triggerRef.current;
      if (!trigger) return;

      const rect = trigger.getBoundingClientRect();
      const visual = window.visualViewport;
      const panel = panelRef.current;

      const triggerBox: Caixa = {
        topo: rect.top,
        base: rect.bottom,
        esquerda: rect.left,
        direita: rect.right,
      };

      const layoutWindow = {
        largura: document.documentElement.clientWidth || window.innerWidth,
        altura: window.innerHeight,
      };

      const reference = probeRef?.current
        ? readProbeReference(probeRef.current)
        : undefined;

      // Escreve a largura antes de ler `scrollHeight` para considerar quebra de linha real.
      const horizontal = calcularAncoragemDoPainel({
        gatilho: triggerBox,
        janela: layoutWindow,
        referencia: reference,
        afastamento: offset,
        lado: "baixo",
        alinhamento: alignment,
        larguraFixa: fixedWidth,
      });

      if (panel) {
        panel.style.width = `${horizontal.largura}px`;
        maxNaturalHeightRef.current = Math.max(
          maxNaturalHeightRef.current,
          panel.scrollHeight + 2,
        );
      }

      const fit = calcularPosicaoDoPainel({
        gatilho: { topo: rect.top, base: rect.bottom },
        janela: {
          topo: visual?.offsetTop ?? 0,
          altura: visual?.height ?? window.innerHeight,
        },
        afastamento: offset,
        teto: ceiling,
        alturaDesejada: panel ? maxNaturalHeightRef.current : ceiling,
        ladoFixado: reevaluateSide ? undefined : (sideRef.current ?? undefined),
      });

      sideRef.current = fit.lado;

      const anchor =
        fit.lado === "baixo"
          ? horizontal
          : calcularAncoragemDoPainel({
              gatilho: triggerBox,
              janela: layoutWindow,
              referencia: reference,
              afastamento: offset,
              lado: fit.lado,
              alinhamento: alignment,
              larguraFixa: fixedWidth,
            });

      const visible =
        caixasSeCruzam(triggerBox, {
          topo: 0,
          base: layoutWindow.altura,
          esquerda: 0,
          direita: layoutWindow.largura,
        }) &&
        (!clipperRef.current || caixasSeCruzam(triggerBox, boxOf(clipperRef.current)));

      const next: PanelMeasure = {
        ...fit,
        ancoragem: visible ? anchor : null,
      };

      setMeasure((prev) =>
        prev.lado === next.lado &&
        prev.alturaMaxima === next.alturaMaxima &&
        sameAnchor(prev.ancoragem, next.ancoragem)
          ? prev
          : next,
      );
    },
    [triggerRef, panelRef, probeRef, offset, ceiling, alignment, fixedWidth],
  );

  useIsomorphicLayoutEffect(() => {
    if (!open) return;
    sideRef.current = null;
    maxNaturalHeightRef.current = 0;
    clipperRef.current = triggerRef.current ? findClipper(triggerRef.current) : null;
    measurePanel(true);
  }, [open, measurePanel, triggerRef]);

  useEffect(() => {
    if (!open) return;

    const onScroll = () => measurePanel(false);
    const onResize = () => measurePanel(true);

    window.addEventListener("scroll", onScroll, { passive: true, capture: true });
    window.addEventListener("resize", onResize, { passive: true });
    window.visualViewport?.addEventListener("resize", onResize);

    return () => {
      window.removeEventListener("scroll", onScroll, { capture: true });
      window.removeEventListener("resize", onResize);
      window.visualViewport?.removeEventListener("resize", onResize);
    };
  }, [open, measurePanel]);

  return measure;
}
