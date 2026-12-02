import type { JSX } from "preact";
import { useEffect, useId, useMemo, useRef, useState } from "preact/hooks";
import { useI18n } from "../../i18n";
import { Icon } from "../Icon";
import { useMenuChoreography } from "./useMenuChoreography";

export interface SelectOption {
  value: string;
  label: string;
  hint?: string;
  disabled?: boolean;
}

export interface SelectMenuProps {
  value: string | null;
  options: readonly SelectOption[];
  placeholder?: string;
  onChange: (value: string) => void;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  size?: "sm" | "md" | "lg";
  disabled?: boolean;
  align?: "start" | "end";
  searchable?: boolean;
  searchPlaceholder?: string;
  emptyLabel?: string;
  className?: string;
  id?: string;
}

const OFFSET = 8;
const CEILING = 304;
const SEARCH_THRESHOLD = 8;

function comparableText(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function filterOptions(
  options: readonly SelectOption[],
  query: string,
): readonly SelectOption[] {
  const terms = comparableText(query).split(/\s+/).filter(Boolean);
  if (terms.length === 0) return options;
  return options.filter((opt) => {
    const haystack = comparableText(
      opt.hint ? `${opt.label} ${opt.hint}` : opt.label,
    );
    return terms.every((term) => haystack.includes(term));
  });
}

function findNextEnabled(
  options: readonly SelectOption[],
  start: number,
  step: 1 | -1,
): number {
  const len = options.length;
  if (len === 0) return 0;
  for (let offset = 1; offset <= len; offset++) {
    const idx = (start + step * offset + len) % len;
    if (!options[idx]?.disabled) return idx;
  }
  return start;
}

function findEdgeEnabled(options: readonly SelectOption[], fromEnd: boolean): number {
  if (options.length === 0) return 0;
  if (!fromEnd) {
    const first = options.findIndex((o) => !o.disabled);
    return first >= 0 ? first : 0;
  }
  for (let i = options.length - 1; i >= 0; i--) {
    if (!options[i]?.disabled) return i;
  }
  return options.length - 1;
}

/**
 * Seletor suspenso coreografado que substitui controles nativos em toda a UI.
 */
export function SelectMenu({
  value,
  options,
  placeholder,
  onChange,
  ariaLabel,
  ariaLabelledBy,
  size = "md",
  disabled = false,
  align = "start",
  searchable = false,
  searchPlaceholder,
  emptyLabel,
  className,
  id,
}: SelectMenuProps): JSX.Element {
  const { t } = useI18n();
  const autoId = useId();
  const listId = `${autoId}-listbox`;

  const [focusedIndex, setFocusedIndex] = useState(0);
  const [query, setQuery] = useState("");
  const [hasFiltered, setHasFiltered] = useState(false);

  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const probeRef = useRef<HTMLSpanElement>(null);
  const itemsRef = useRef<(HTMLDivElement | null)[]>([]);
  const searchRef = useRef<HTMLInputElement>(null);
  const barRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const hasSearch = Boolean(searchable) && options.length >= SEARCH_THRESHOLD;
  const visible = useMemo(
    () => (hasSearch ? filterOptions(options, query) : options),
    [hasSearch, options, query],
  );

  const {
    state,
    mounted,
    open,
    openMenu,
    close,
    panelRef,
    panelStyle,
    itemStyle,
    side,
    maxHeight,
    anchor,
  } = useMenuChoreography({
    containerRef,
    triggerRef,
    probeRef,
    listRef: hasSearch ? listRef : undefined,
    offset: OFFSET,
    ceiling: CEILING,
    align,
  });

  const selectedIndex = options.findIndex((o) => o.value === value);
  const resolvedPlaceholder = placeholder ?? t("common.selectPlaceholder");
  const resolvedSearchPlaceholder = searchPlaceholder ?? t("common.filterOptions");
  const resolvedEmptyLabel = emptyLabel ?? t("common.noOptions");
  const currentLabel =
    selectedIndex >= 0 ? options[selectedIndex].label : resolvedPlaceholder;

  const barAtBottom = side === "cima";
  const listLines = hasSearch && visible.length === 0 ? 1 : visible.length;
  const totalLines = hasSearch ? listLines + 1 : visible.length;
  const itemOffset = hasSearch && !barAtBottom ? 1 : 0;

  function lineStyle(index: number): JSX.CSSProperties | undefined {
    return hasFiltered ? undefined : itemStyle(index, totalLines);
  }

  function handleOpen() {
    if (disabled) return;
    setQuery("");
    setHasFiltered(false);
    const initial =
      selectedIndex >= 0 && !options[selectedIndex]?.disabled
        ? selectedIndex
        : findEdgeEnabled(options, false);
    setFocusedIndex(initial);
    openMenu();
  }

  function handleToggle() {
    if (open) close();
    else handleOpen();
  }

  function chooseOption(option: SelectOption, immediate = false) {
    if (option.disabled) return;
    onChange(option.value);
    close(immediate);
    triggerRef.current?.focus();
  }

  function handleType(text: string) {
    setQuery(text);
    setHasFiltered(true);
    const nextFiltered = filterOptions(options, text);
    setFocusedIndex(findEdgeEnabled(nextFiltered, false));
  }

  useEffect(() => {
    if (!open || hasSearch) return;
    itemsRef.current[focusedIndex]?.focus();
  }, [open, hasSearch, focusedIndex]);

  const focusedOnOpenRef = useRef(false);
  useEffect(() => {
    if (!open || !hasSearch) {
      focusedOnOpenRef.current = false;
      return;
    }
    if (anchor === null || focusedOnOpenRef.current) return;
    focusedOnOpenRef.current = true;
    searchRef.current?.focus();
  }, [open, hasSearch, anchor]);

  useEffect(() => {
    if (!open || !hasSearch) return;
    const panel = panelRef.current;
    const item = itemsRef.current[focusedIndex];
    if (!panel || !item) return;

    const barH = barRef.current?.offsetHeight ?? 0;
    const topPad = barAtBottom ? 0 : barH;
    const bottomPad = barAtBottom ? barH : 0;

    const top = item.offsetTop - topPad;
    const bottom = item.offsetTop + item.offsetHeight + bottomPad;

    if (top < panel.scrollTop) {
      panel.scrollTop = top;
    } else if (bottom > panel.scrollTop + panel.clientHeight) {
      panel.scrollTop = bottom - panel.clientHeight;
    }
  }, [open, hasSearch, focusedIndex, query, barAtBottom, panelRef]);

  useEffect(() => {
    if (disabled && mounted) close(true);
  }, [disabled, mounted, close]);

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
        event.key === "ArrowUp" ||
        event.key === "Enter" ||
        event.key === " "
      ) {
        event.preventDefault();
        handleOpen();
      }
      return;
    }

    const total = visible.length;

    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (total > 0) setFocusedIndex((i) => findNextEnabled(visible, i, 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      if (total > 0) setFocusedIndex((i) => findNextEnabled(visible, i, -1));
    } else if (event.key === "Home" && !hasSearch) {
      event.preventDefault();
      setFocusedIndex(findEdgeEnabled(visible, false));
    } else if (event.key === "End" && !hasSearch) {
      event.preventDefault();
      setFocusedIndex(findEdgeEnabled(visible, true));
    } else if (event.key === "Enter" || (event.key === " " && !hasSearch)) {
      event.preventDefault();
      const chosen = visible[focusedIndex];
      if (chosen && !chosen.disabled) chooseOption(chosen, true);
    } else if (event.key === "Tab") {
      close(true);
      triggerRef.current?.focus();
    }
  }

  const originX = align === "end" ? "right" : "left";
  const originY = side === "cima" ? "bottom" : "top";

  const items = visible.map((opt, i) => {
    const isSelected = opt.value === value;
    const isFocused = hasSearch && i === focusedIndex;
    return (
      <div
        key={opt.value}
        ref={(el) => {
          itemsRef.current[i] = el;
        }}
        id={hasSearch ? `${listId}-${i}` : undefined}
        data-menu-item
        role="option"
        tabIndex={-1}
        aria-selected={isSelected}
        aria-disabled={opt.disabled || undefined}
        onClick={() => chooseOption(opt)}
        style={lineStyle(i + itemOffset)}
        class={`dd-item${isSelected ? " selected" : ""}${isFocused ? " active" : ""}${opt.disabled ? " disabled" : ""}`}
      >
        <span class="dd-item-body">
          <span class="dd-item-label">{opt.label}</span>
          {opt.hint && <span class="dd-item-hint">{opt.hint}</span>}
        </span>
        {isSelected && <Icon name="check" size={14} class="dd-check" />}
      </div>
    );
  });

  const searchBar = hasSearch ? (
    <div
      ref={barRef}
      data-menu-barra
      class={`dd-search-bar${barAtBottom ? " bottom" : ""}`}
      style={{
        ...lineStyle(barAtBottom ? listLines : 0),
        ...(barAtBottom ? { order: 99 } : {}),
      }}
    >
      <div class="dd-search-wrap">
        <Icon name="search" size={14} class="dd-search-icon" />
        <input
          ref={searchRef}
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={
            visible[focusedIndex] ? `${listId}-${focusedIndex}` : undefined
          }
          aria-label={resolvedSearchPlaceholder}
          autocomplete="off"
          value={query}
          onInput={(e) => handleType((e.target as HTMLInputElement).value)}
          placeholder={resolvedSearchPlaceholder}
          class="dd-search-input"
        />
      </div>
    </div>
  ) : null;

  return (
    <div
      ref={containerRef}
      class={`dd-root${className ? ` ${className}` : ""}`}
      onKeyDown={handleKeyDown}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        onClick={handleToggle}
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        class={`dd-trigger dd-trigger-${size}${selectedIndex < 0 ? " placeholder" : ""}${open ? " open" : ""}`}
      >
        <span class="dd-trigger-text">{currentLabel}</span>
        <Icon name="chevronDown" size={14} class={`dd-chevron${open ? " open" : ""}`} />
      </button>

      {mounted && (
        <span ref={probeRef} aria-hidden="true" class="dd-probe" />
      )}

      {mounted && (
        <div
          ref={panelRef}
          data-menu-painel
          role={hasSearch ? undefined : "listbox"}
          aria-label={hasSearch ? undefined : (ariaLabel ?? resolvedPlaceholder)}
          style={{
            ...panelStyle,
            maxHeight: `${maxHeight}px`,
            left: anchor ? `${anchor.esquerda}px` : undefined,
            width: anchor ? `${anchor.largura}px` : undefined,
            top: anchor?.topo !== null && anchor?.topo !== undefined ? `${anchor.topo}px` : undefined,
            bottom:
              anchor?.base !== null && anchor?.base !== undefined ? `${anchor.base}px` : undefined,
            transformOrigin: `${originY} ${originX}`,
          }}
          class={`dd-panel${hasSearch ? (barAtBottom ? " has-search-bottom" : " has-search-top") : ""}${state === "closing" ? " closing" : ""}${anchor === null ? " hidden-measure" : ""}`}
        >
          {searchBar}

          {hasSearch ? (
            <div
              ref={listRef}
              id={listId}
              role="listbox"
              aria-label={ariaLabel ?? resolvedPlaceholder}
              class="dd-list"
            >
              {items}
            </div>
          ) : (
            items
          )}

          {hasSearch && (
            <p
              data-menu-aviso
              aria-live="polite"
              class={`dd-empty${visible.length === 0 ? " visible" : ""}`}
              style={visible.length === 0 ? lineStyle(itemOffset) : undefined}
            >
              {visible.length === 0 ? resolvedEmptyLabel : ""}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
