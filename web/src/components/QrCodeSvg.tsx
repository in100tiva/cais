import type { JSX } from "preact";
import { useMemo } from "preact/hooks";
import { encodeQrMatrix, qrMatrixToPath } from "../lib/qrcode";

export interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
  class?: string;
}

/**
 * Renderiza um QR Code SVG inline direto da matriz booleana (sem innerHTML/XSS).
 */
export function QrCodeSvg({
  value,
  size = 184,
  label = "QR Code",
  class: className,
}: QrCodeSvgProps): JSX.Element {
  const { viewBoxSize, pathData } = useMemo(() => {
    const matrix = encodeQrMatrix(value);
    return qrMatrixToPath(matrix);
  }, [value]);

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
      width={size}
      height={size}
      shape-rendering="crispEdges"
      role="img"
      aria-label={label}
      class={className}
    >
      <rect width={viewBoxSize} height={viewBoxSize} fill="#ffffff" />
      <path d={pathData} fill="#0f0f0f" />
    </svg>
  );
}
