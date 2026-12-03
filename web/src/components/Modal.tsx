import type { ComponentChildren, JSX } from "preact";
import { createPortal } from "preact/compat";
import { useEffect, useRef } from "preact/hooks";
import { useI18n } from "../i18n";
import { FOCAVEIS, proximoFoco } from "../lib/focusTrap";
import { Icon } from "./Icon";

interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ComponentChildren;
}

export function Modal({ open, title, onClose, children }: ModalProps): JSX.Element | null {
  const { t } = useI18n();

  const caixa = useRef<HTMLDivElement>(null);
  // Os chamadores passam `onClose` novo a cada render; pelo ref, o efeito só roda ao abrir e fechar.
  const fechar = useRef(onClose);
  fechar.current = onClose;

  useEffect(() => {
    if (!open) return;
    const quemAbriu = document.activeElement as HTMLElement | null;
    const focaveis = () => Array.from(caixa.current?.querySelectorAll<HTMLElement>(FOCAVEIS) ?? []);
    // Entra no primeiro campo; sem campo, no primeiro botão depois do X; sem nada, no próprio diálogo.
    const lista = focaveis();
    const campo = lista.find((el) => el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement);
    (campo ?? lista[1] ?? lista[0] ?? caixa.current)?.focus();
    // Campo escondido (display: none) não recebe foco: aí o foco fica no próprio diálogo, nunca fora dele.
    if (!caixa.current?.contains(document.activeElement)) caixa.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      // Respeita Escape já consumido por dropdowns/menus abertos dentro do modal.
      if (e.defaultPrevented) return;
      if (e.key === "Escape") {
        fechar.current();
        return;
      }
      if (e.key !== "Tab") return;
      const f = focaveis();
      const destino = proximoFoco(f.length, f.indexOf(document.activeElement as HTMLElement), e.shiftKey);
      if (destino === null) return;
      e.preventDefault();
      f[destino].focus();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      // Foco volta para quem abriu, se ele ainda estiver na página.
      if (quemAbriu?.isConnected) quemAbriu.focus();
    };
  }, [open]);

  if (!open) return null;

  // No body: um ancestral com `transform` (animação de página) prenderia o `position: fixed` a ele.
  return createPortal(
    <div
      class="modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={caixa} class="modal-dialog" role="dialog" aria-modal="true" aria-label={title} tabIndex={-1}>
        <div class="modal-header">
          <h2 class="modal-title">{title}</h2>
          <button
            type="button"
            class="btn btn-ghost btn-icon btn-sm"
            aria-label={t("common.close")}
            onClick={onClose}
          >
            <Icon name="close" size={16} />
          </button>
        </div>
        {children}
      </div>
    </div>,
    document.body,
  );
}
