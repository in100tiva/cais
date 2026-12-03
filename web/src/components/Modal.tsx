import type { ComponentChildren, JSX } from "preact";
import { createPortal } from "preact/compat";
import { useEffect } from "preact/hooks";
import { useI18n } from "../i18n";
import { Icon } from "./Icon";

interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ComponentChildren;
}

export function Modal({ open, title, onClose, children }: ModalProps): JSX.Element | null {
  const { t } = useI18n();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      // Respeita Escape já consumido por dropdowns/menus abertos dentro do modal.
      if (e.defaultPrevented) return;
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  // No body: um ancestral com `transform` (animação de página) prenderia o `position: fixed` a ele.
  return createPortal(
    <div
      class="modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div class="modal-dialog" role="dialog" aria-modal="true" aria-label={title}>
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
