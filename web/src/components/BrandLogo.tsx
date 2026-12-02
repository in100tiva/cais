import type { JSX } from "preact";

interface BrandLogoProps {
  size?: number;
  class?: string;
}

export function BrandLogo({ size = 32, class: className }: BrandLogoProps): JSX.Element {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      class={className ? `brand-logo-svg ${className}` : "brand-logo-svg"}
    >
      <rect
        x="0.5"
        y="0.5"
        width="31"
        height="31"
        rx="7.5"
        fill="#0f0f0f"
        stroke="#ffffff"
        stroke-opacity="0.14"
      />
      <path d="M9 10h14v4H13v4h8v4H9V10z" fill="#ffffff" />
      <circle cx="22" cy="22" r="3" fill="#1a9e5c" />
    </svg>
  );
}
