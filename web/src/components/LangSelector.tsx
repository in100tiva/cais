import type { JSX } from "preact";
import { SUPPORTED_LOCALES, useI18n } from "../i18n";
import type { LocaleCode } from "../types";
import { Icon } from "./Icon";

export function LangCompactSelect({ persistBackend = true }: { persistBackend?: boolean }): JSX.Element {
  const { locale, setLocale, t } = useI18n();
  return (
    <label class="row" style={{ gap: "6px", flex: 1 }}>
      <Icon name="globe" size={14} />
      <select
        class="select"
        aria-label={t("nav.language")}
        value={locale}
        style={{ padding: "5px 8px", fontSize: "12px" }}
        onChange={(e) => {
          const val = (e.target as HTMLSelectElement).value as LocaleCode;
          void setLocale(val, persistBackend);
        }}
      >
        {SUPPORTED_LOCALES.map((loc) => (
          <option key={loc.code} value={loc.code}>
            {loc.nativeName}
          </option>
        ))}
      </select>
    </label>
  );
}

export function LangCardsSelector(): JSX.Element {
  const { locale, setLocale } = useI18n();
  return (
    <div class="lang-grid">
      {SUPPORTED_LOCALES.map((loc) => {
        const active = loc.code === locale;
        return (
          <button
            key={loc.code}
            type="button"
            class={`lang-card${active ? " active" : ""}`}
            aria-pressed={active}
            onClick={() => void setLocale(loc.code, true)}
          >
            <div>
              <div class="lang-card-name">{loc.nativeName}</div>
              <div class="lang-card-code">{loc.code}</div>
            </div>
            {active && <Icon name="check" size={16} />}
          </button>
        );
      })}
    </div>
  );
}
