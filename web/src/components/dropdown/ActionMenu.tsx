import type { ComponentChildren, JSX } from "preact";
import { createPortal } from "preact/compat";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { useMenuChoreography } from "./useMenuChoreography";

export interface ActionMenuItem {
  kind?: "item";
  id: string;
  label: string;
  hint?: string;
  icon?: ComponentChildren;
  tone?: "default" | "danger";
  disabled?: boolean;
  opensModal?: boolean;
  onSelect?: () => void;
  href?: string;
}

export type ActionMenuLine =
  | ActionMenuItem
  | { kind: "separator"; id: string }
  | { kind: "note"; id: string; text: ComponentChildren };

export interface ActionMenuProps {
  lines: readonly ActionMenuLine[];
  ariaLabel: string;
  width?: number;
  align?: "start" | "end";
  triggerClassName?: string;
  children: (state: { open: boolean }) => ComponentChildren;
}

const useIsomorphicLayoutEffect =
  typeof window === "undefined" ? useEffect : useLayoutEffect;

const MARGEM_JANELA = 8;
const AFASTAMENTO = 6;
const ALTURA_ESTIMADA = 44;

function isMenuItem(line: ActionMenuLine): line is ActionMenuItem {
  return line.kind === undefined || line.kind === "item";
}

/**
 * Menu de ações contextual renderizado em portal para escapar de containers com
 * `overflow: hidden`, compartilhando a coreografia de entrada e saída WAAPI.
 */
export function ActionMenu({
  lines,
  ariaLabel,
  width = 248,
  align = "end",
  triggerClassName,
  children,
}: ActionMenuProps): JSX.Element {
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemsRef = useRef(new Map<string, HTMLElement | null>());
  const [focusedIndex, setFocusedIndex] = useState(0);
  const [pos, setPos] = useState<{ top: number; left: number; opensUp: boolean } | null>(null);

  const {
    state,
    mounted,
    open,
    openMenu,
    close,
    panelRef,
    panelStyle,
    itemStyle,
  } = useMenuChoreography({ containerRef });

  const items = lines.filter(isMenuItem);

  const positionPanel = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;

    const rect = trigger.getBoundingClientRect();
    const measuredWidth = Math.min(width, Math.max(160, window.innerWidth - 2 * MARGEM_JANELA));
    const height =
      panelRef.current?.offsetHeight ?? lines.length * ALTURA_ESTIMADA + 16;

    const spaceBelow = window.innerHeight - rect.bottom - AFASTAMENTO;
    const spaceAbove = rect.top - AFASTAMENTO;
    const opensUp = spaceBelow < height && spaceAbove > spaceBelow;

    const preferredLeft =
      align === "start" ? rect.left : rect.right - measuredWidth;
    const maxLeft = window.innerWidth - measuredWidth - MARGEM_JANELA;

    setPos({
      top: opensUp
        ? Math.max(MARGEM_JANELA, rect.top - AFASTAMENTO - height)
        : rect.bottom + AFASTAMENTO,
      left: Math.min(Math.max(MARGEM_JANELA, preferredLeft), Math.max(MARGEM_JANELA, maxLeft)),
      opensUp,
    });
  }, [panelRef, lines.length, width, align]);

  function handleOpen() {
    setFocusedIndex(0);
    positionPanel();
    openMenu();
  }

  function handleToggle() {
    if (open) close();
    else handleOpen();
  }

  useIsomorphicLayoutEffect(() => {
    if (!mounted) return;
    positionPanel();
  }, [mounted, positionPanel]);

  useEffect(() => {
    if (!mounted) return;
    const reposition = () => positionPanel();
    window.addEventListener("scroll", reposition, { passive: true, capture: true });
    window.addEventListener("resize", reposition, { passive: true });
    return () => {
      window.removeEventListener("scroll", reposition, { capture: true });
      window.removeEventListener("resize", reposition);
    };
  }, [mounted, positionPanel]);

  const focusedId = items[focusedIndex]?.id;
  useEffect(() => {
    if (!open || !focusedId) return;
    itemsRef.current.get(focusedId)?.focus();
  }, [open, focusedId]);

  function chooseItem(item: ActionMenuItem, immediate: boolean) {
    if (item.disabled) return;
    item.onSelect?.();
    close(immediate || item.opensModal === true);
    triggerRef.current?.focus();
  }

  function handleKeyDown(event: JSX.TargetedKeyboardEvent<HTMLElement>) {
    if (event.key === "Escape") {
      if (!open) return;
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation?.();
      close(true);
      triggerRef.current?.focus();
      return;
    }

    if (!open) {
      if (
        event.key === "ArrowDown" ||
        event.key === "Enter" ||
        event.key === " "
      ) {
        event.preventDefault();
        handleOpen();
      }
      return;
    }

    if (items.length === 0) return;

    if (event.key === "ArrowDown") {
      event.preventDefault();
      setFocusedIndex((i) => (i + 1) % items.length);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setFocusedIndex((i) => (i - 1 + items.length) % items.length);
    } else if (event.key === "Home") {
      event.preventDefault();
      setFocusedIndex(0);
    } else if (event.key === "End") {
      event.preventDefault();
      setFocusedIndex(items.length - 1);
    } else if (event.key === "Enter" || event.key === " ") {
      const item = items[focusedIndex];
      if (!item || item.disabled) {
        event.preventDefault();
        return;
      }
      if (item.href) {
        close(true);
        return;
      }
      event.preventDefault();
      chooseItem(item, true);
    } else if (event.key === "Tab") {
      close(true);
      triggerRef.current?.focus();
    }
  }

  const origin = pos?.opensUp
    ? align === "end"
      ? "bottom right"
      : "bottom left"
    : align === "end"
      ? "top right"
      : "top left";

  const portal =
    mounted && typeof document !== "undefined"
      ? createPortal(
          <div
            ref={panelRef}
            data-menu-painel
            role="menu"
            aria-label={ariaLabel}
            onKeyDown={handleKeyDown}
            style={{
              ...panelStyle,
              top: `${pos?.top ?? 0}px`,
              left: `${pos?.left ?? 0}px`,
              width: `${width}px`,
              maxWidth: `calc(100vw - ${2 * MARGEM_JANELA}px)`,
              transformOrigin: origin,
            }}
            class={`dd-panel dd-action-panel${state === "closing" ? " closing" : ""}${pos === null ? " hidden-measure" : ""}`}
          >
            {lines.map((line, i) => {
              const style = itemStyle(i);

              if (line.kind === "separator") {
                return (
                  <div
                    key={line.id}
                    data-menu-item
                    role="none"
                    style={style}
                    class="dd-separator-wrap"
                  >
                    <div class="dd-separator" />
                  </div>
                );
              }

              if (line.kind === "note") {
                return (
                  <div
                    key={line.id}
                    data-menu-item
                    role="none"
                    style={style}
                    class="dd-note"
                  >
                    {line.text}
                  </div>
                );
              }

              const content = (
                <>
                  {line.icon && (
                    <span class={`dd-action-icon${line.hint ? " top" : ""}`}>
                      {line.icon}
                    </span>
                  )}
                  <span class="dd-item-body">
                    <span class="dd-item-label">{line.label}</span>
                    {line.hint && <span class="dd-item-hint">{line.hint}</span>}
                  </span>
                </>
              );

              const itemClass = `dd-item dd-action-item${line.tone === "danger" ? " danger" : ""}${line.disabled ? " disabled" : ""}`;

              if (line.href && !line.disabled) {
                return (
                  <a
                    key={line.id}
                    href={line.href}
                    ref={(el) => {
                      itemsRef.current.set(line.id, el);
                    }}
                    data-menu-item
                    role="menuitem"
                    tabIndex={-1}
                    onClick={() => close(true)}
                    style={style}
                    class={itemClass}
                  >
                    {content}
                  </a>
                );
              }

              return (
                <button
                  key={line.id}
                  type="button"
                  ref={(el) => {
                    itemsRef.current.set(line.id, el);
                  }}
                  data-menu-item
                  role="menuitem"
                  tabIndex={-1}
                  aria-disabled={line.disabled || undefined}
                  onClick={() => chooseItem(line, false)}
                  style={style}
                  class={itemClass}
                >
                  {content}
                </button>
              );
            })}
          </div>,
          document.body,
        )
      : null;

  return (
    <div ref={containerRef} class="dd-root dd-action-root" onKeyDown={handleKeyDown}>
      <button
        ref={triggerRef}
        type="button"
        onClick={handleToggle}
        aria-label={ariaLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        class={triggerClassName || "btn btn-ghost btn-icon btn-sm"}
      >
        {children({ open })}
      </button>
      {portal}
    </div>
  );
}
