import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";
import { useI18n } from "../i18n";
import { Icon } from "./Icon";
import { Modal } from "./Modal";

/** Exclusão no padrão Vercel: o botão só libera depois de digitar o nome exato do app. */
export function DeleteAppDialog({
  name,
  open,
  deleting,
  onCancel,
  onConfirm,
}: {
  name: string;
  open: boolean;
  deleting: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}): JSX.Element {
  const { t } = useI18n();
  const [digitado, setDigitado] = useState("");
  useEffect(() => {
    if (open) setDigitado("");
  }, [open]);
  // Nome vazio nunca confere: sem alvo, o botão fica desligado.
  const confere = name !== "" && digitado.trim() === name;

  return (
    <Modal open={open} title={t("apps.deleteTitle")} onClose={() => !deleting && onCancel()}>
      <form
        class="stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (confere && !deleting) onConfirm();
        }}
      >
        <p style={{ margin: 0 }}>{t("apps.deleteConfirm", { name })}</p>
        <div class="notice notice-err">{t("apps.deleteIrreversible")}</div>
        <div class="field">
          <label class="field-label" for="excluir-app-nome">
            {t("apps.deleteTypeName", { name })}
          </label>
          <input
            id="excluir-app-nome"
            class="input mono"
            value={digitado}
            onInput={(e) => setDigitado((e.target as HTMLInputElement).value)}
            autoComplete="off"
            spellcheck={false}
            disabled={deleting}
          />
        </div>
        <div class="modal-footer">
          <button type="button" class="btn" disabled={deleting} onClick={onCancel}>
            {t("common.cancel")}
          </button>
          <button type="submit" class="btn btn-danger" disabled={!confere || deleting}>
            <Icon name="trash" size={14} />
            <span>{t("common.delete")}</span>
          </button>
        </div>
      </form>
    </Modal>
  );
}
