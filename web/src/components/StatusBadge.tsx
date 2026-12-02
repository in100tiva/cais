import type { JSX } from "preact";

export type BadgeTone = "ok" | "warn" | "err" | "accent" | "neutral";

export function StatusBadge({
  tone = "neutral",
  label,
  dot = true,
}: {
  tone?: BadgeTone;
  label: string;
  dot?: boolean;
}): JSX.Element {
  const cls = tone === "neutral" ? "badge" : `badge badge-${tone}`;
  return (
    <span class={cls}>
      {dot && <span class="status-dot" aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
}
