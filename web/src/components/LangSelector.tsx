import type { JSX } from "preact";
import { SUPPORTED_LOCALES, useI18n } from "../i18n";
import type { LocaleCode } from "../types";
import { SelectMenu, type SelectOption } from "./dropdown";
import { Icon } from "./Icon";

export function LangCompactSelect({
  persistBackend = true,
  align = "end",
}: {
  persistBackend?: boolean;
  align?: "start" | "end";
}): JSX.Element {
  const { locale, setLocale, t } = useI18n();

  const options: SelectOption[] = SUPPORTED_LOCALES.map((loc) => ({
    value: loc.code,
    label: loc.nativeName,
    hint: loc.shortLabel,
  }));

  return (
    <div class="lang-compact">
      <Icon name="globe" size={15} class="lang-compact-icon" />
      <div class="lang-compact-menu nav-label">
        <SelectMenu
          value={locale}
          options={options}
          onChange={(val) => void setLocale(val as LocaleCode, persistBackend)}
          ariaLabel={t("nav.language")}
          size="sm"
          align={align}
        />
      </div>
    </div>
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
