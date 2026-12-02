import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";
import { useI18n } from "../i18n";
import { Icon } from "./Icon";

export type ToastKind = "success" | "error" | "info";

interface ToastItem {
  id: number;
  kind: ToastKind;
  text: string;
}

let nextId = 1;
let toastsState: ToastItem[] = [];
const listeners = new Set<() => void>();

function notify(): void {
  for (const fn of listeners) fn();
}

export function pushToast(kind: ToastKind, text: string): void {
  const id = nextId++;
  toastsState = [...toastsState, { id, kind, text }];
  notify();
  setTimeout(() => {
    toastsState = toastsState.filter((item) => item.id !== id);
    notify();
  }, 4200);
}

export function dismissToast(id: number): void {
  toastsState = toastsState.filter((item) => item.id !== id);
  notify();
}

export function ToastContainer(): JSX.Element | null {
  const { t } = useI18n();
  const [items, setItems] = useState<ToastItem[]>(toastsState);

  useEffect(() => {
    const sync = () => setItems([...toastsState]);
    listeners.add(sync);
    return () => {
      listeners.delete(sync);
    };
  }, []);

  if (items.length === 0) return null;

  return (
    <div class="toast-stack" role="status" aria-live="polite">
      {items.map((item) => (
        <div key={item.id} class={`toast toast-${item.kind}`}>
          <span class="toast-text">{item.text}</span>
          <button
            type="button"
            class="btn btn-ghost btn-icon btn-sm"
            aria-label={t("common.close")}
            onClick={() => dismissToast(item.id)}
          >
            <Icon name="close" size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}
