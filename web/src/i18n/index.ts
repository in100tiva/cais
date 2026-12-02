import { useEffect, useState } from "preact/hooks";
import { apiJson } from "../api";
import type { LocaleCode } from "../types";
import ptBR from "./locales/pt-BR.json";
import en from "./locales/en.json";
import zhCN from "./locales/zh-CN.json";
import hi from "./locales/hi.json";
import es from "./locales/es.json";
import fr from "./locales/fr.json";

const STORAGE_KEY = "cais_lang";

export interface LocaleInfo {
  code: LocaleCode;
  nativeName: string;
  shortLabel: string;
}

export const SUPPORTED_LOCALES: LocaleInfo[] = [
  { code: "pt-BR", nativeName: "Português (Brasil)", shortLabel: "PT" },
  { code: "en", nativeName: "English", shortLabel: "EN" },
  { code: "zh-CN", nativeName: "简体中文", shortLabel: "中文" },
  { code: "hi", nativeName: "हिन्दी", shortLabel: "HI" },
  { code: "es", nativeName: "Español", shortLabel: "ES" },
  { code: "fr", nativeName: "Français", shortLabel: "FR" },
];

type Dict = Record<string, string>;

const DICTS: Record<LocaleCode, Dict> = {
  "pt-BR": ptBR,
  en,
  "zh-CN": zhCN,
  hi,
  es,
  fr,
};

export function normalizeLocale(input?: string | null): LocaleCode | null {
  if (!input) return null;
  const raw = input.trim();
  const lower = raw.toLowerCase();
  if (lower === "pt-br" || lower === "pt" || lower.startsWith("pt-")) return "pt-BR";
  if (lower === "en" || lower.startsWith("en-")) return "en";
  if (lower === "zh-cn" || lower === "zh" || lower.startsWith("zh-hans") || lower.startsWith("zh-")) return "zh-CN";
  if (lower === "hi" || lower.startsWith("hi-")) return "hi";
  if (lower === "es" || lower.startsWith("es-")) return "es";
  if (lower === "fr" || lower.startsWith("fr-")) return "fr";
  return null;
}

function detectInitialLocale(): LocaleCode {
  try {
    const saved = normalizeLocale(localStorage.getItem(STORAGE_KEY));
    if (saved) return saved;
  } catch {
    // ignore
  }
  if (typeof navigator !== "undefined") {
    const navList = navigator.languages?.length ? navigator.languages : [navigator.language];
    for (const candidate of navList) {
      const match = normalizeLocale(candidate);
      if (match) return match;
    }
  }
  return "pt-BR";
}

let currentLocale: LocaleCode = detectInitialLocale();
const listeners = new Set<() => void>();

function syncDocumentLang(code: LocaleCode): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = code;
  }
}
syncDocumentLang(currentLocale);

function notify(): void {
  for (const fn of listeners) fn();
}

export function getLocale(): LocaleCode {
  return currentLocale;
}

export function applyBackendLocale(code?: string | null): void {
  const normalized = normalizeLocale(code);
  if (!normalized) return;
  try {
    localStorage.setItem(STORAGE_KEY, normalized);
  } catch {
    // ignore
  }
  if (normalized !== currentLocale) {
    currentLocale = normalized;
    syncDocumentLang(normalized);
    notify();
  }
}

export async function setLocale(code: LocaleCode, persistBackend = true): Promise<void> {
  currentLocale = code;
  syncDocumentLang(code);
  try {
    localStorage.setItem(STORAGE_KEY, code);
  } catch {
    // ignore
  }
  notify();

  if (persistBackend) {
    try {
      await apiJson("PUT", "/api/settings", { language: code }, { skipAuthRedirect: true });
    } catch {
      // ignore if unauthenticated or offline; local preference already saved
    }
  }
}

export function t(key: string, vars?: Record<string, string | number>): string {
  const dict = DICTS[currentLocale] || DICTS["pt-BR"];
  let text = dict[key] ?? DICTS["pt-BR"][key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.split(`{{${k}}}`).join(String(v));
    }
  }
  return text;
}

export function useI18n(): {
  locale: LocaleCode;
  setLocale: typeof setLocale;
  t: typeof t;
} {
  const [loc, setLoc] = useState<LocaleCode>(currentLocale);

  useEffect(() => {
    const update = () => setLoc(currentLocale);
    listeners.add(update);
    return () => {
      listeners.delete(update);
    };
  }, []);

  return { locale: loc, setLocale, t };
}
