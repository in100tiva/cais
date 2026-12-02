import { useId } from "preact/hooks";
import type { JSX } from "preact";

export interface ToggleProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  id?: string;
}

/**
 * Interruptor deslizante (46×26px com pino 20×20px) no padrão tátil do Notes.
 */
export function Toggle({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  id,
}: ToggleProps): JSX.Element {
  const autoId = useId();
  const switchId = id ?? `${autoId}-switch`;
  const labelId = `${switchId}-label`;
  const descId = `${switchId}-desc`;

  const button = (
    <button
      id={switchId}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-labelledby={label ? labelId : undefined}
      aria-describedby={description ? descId : undefined}
      disabled={disabled}
      class={`toggle${checked ? " on" : ""}`}
      onClick={() => {
        if (!disabled) onChange(!checked);
      }}
    >
      <span class="toggle-knob" aria-hidden="true" />
    </button>
  );

  if (!label && !description) {
    return button;
  }

  return (
    <div class={`toggle-row${disabled ? " disabled" : ""}`}>
      {button}
      <div class="toggle-copy">
        {label && (
          <label id={labelId} for={switchId} class="toggle-label">
            {label}
          </label>
        )}
        {description && (
          <span id={descId} class="toggle-desc">
            {description}
          </span>
        )}
      </div>
    </div>
  );
}
