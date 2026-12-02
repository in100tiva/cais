/**
 * Gerador puro de QR Code ISO/IEC 18004 em TypeScript (byte mode UTF-8).
 *
 * Sem dependências externas nem JSX para rodar diretamente em `node --test`
 * e no bundle Preact com proteção total contra XSS.
 */

export type QrEcLevel = "M" | "L";

export interface QrMatrix {
  version: number;
  size: number;
  ecLevel: QrEcLevel;
  modules: boolean[][];
}

interface VersionSpec {
  version: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
}

/** Especificação ISO/IEC 18004 (versões 1..12) para níveis M e L. */
const VERSION_SPECS: Record<QrEcLevel, readonly VersionSpec[]> = {
  M: [
    { version: 1, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, g2Blocks: 0, g2Data: 0 },
    { version: 2, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, g2Blocks: 0, g2Data: 0 },
    { version: 3, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, g2Blocks: 0, g2Data: 0 },
    { version: 4, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, g2Blocks: 0, g2Data: 0 },
    { version: 5, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, g2Blocks: 0, g2Data: 0 },
    { version: 6, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, g2Blocks: 0, g2Data: 0 },
    { version: 7, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, g2Blocks: 0, g2Data: 0 },
    { version: 8, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39 },
    { version: 9, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37 },
    { version: 10, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44 },
    { version: 11, ecPerBlock: 30, g1Blocks: 1, g1Data: 50, g2Blocks: 4, g2Data: 51 },
    { version: 12, ecPerBlock: 22, g1Blocks: 6, g1Data: 36, g2Blocks: 2, g2Data: 37 },
  ],
  L: [
    { version: 1, ecPerBlock: 7, g1Blocks: 1, g1Data: 19, g2Blocks: 0, g2Data: 0 },
    { version: 2, ecPerBlock: 10, g1Blocks: 1, g1Data: 34, g2Blocks: 0, g2Data: 0 },
    { version: 3, ecPerBlock: 15, g1Blocks: 1, g1Data: 55, g2Blocks: 0, g2Data: 0 },
    { version: 4, ecPerBlock: 20, g1Blocks: 1, g1Data: 80, g2Blocks: 0, g2Data: 0 },
    { version: 5, ecPerBlock: 26, g1Blocks: 1, g1Data: 108, g2Blocks: 0, g2Data: 0 },
    { version: 6, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 0, g2Data: 0 },
    { version: 7, ecPerBlock: 20, g1Blocks: 2, g1Data: 78, g2Blocks: 0, g2Data: 0 },
    { version: 8, ecPerBlock: 24, g1Blocks: 2, g1Data: 97, g2Blocks: 0, g2Data: 0 },
    { version: 9, ecPerBlock: 30, g1Blocks: 2, g1Data: 116, g2Blocks: 0, g2Data: 0 },
    { version: 10, ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69 },
    { version: 11, ecPerBlock: 20, g1Blocks: 4, g1Data: 81, g2Blocks: 0, g2Data: 0 },
    { version: 12, ecPerBlock: 24, g1Blocks: 2, g1Data: 92, g2Blocks: 2, g2Data: 93 },
  ],
};

/** Coordenadas dos padrões de alinhamento para versões 1..12. */
const ALIGN_POSITIONS: readonly (readonly number[])[] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
];

const QUIET_ZONE = 4;

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsComputeRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function totalDataCodewords(spec: VersionSpec): number {
  return spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data;
}

function maxByteCapacity(spec: VersionSpec): number {
  const headerBits = spec.version <= 9 ? 12 : 20;
  return Math.floor((totalDataCodewords(spec) * 8 - headerBits) / 8);
}

function selectSpec(byteLen: number): { spec: VersionSpec; ecLevel: QrEcLevel } {
  const levels: readonly QrEcLevel[] = ["M", "L"];
  for (const ecLevel of levels) {
    for (const spec of VERSION_SPECS[ecLevel]) {
      if (byteLen <= maxByteCapacity(spec)) {
        return { spec, ecLevel };
      }
    }
  }
  throw new Error(`Conteúdo excede a capacidade máxima do QR Code v12 (${byteLen} bytes).`);
}

function encodeDataCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const totalCw = totalDataCodewords(spec);
  const totalBits = totalCw * 8;
  const bits: number[] = [];

  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode (0100) + contador de caracteres (8 bits v1..9, 16 bits v10..12)
  pushBits(0b0100, 4);
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }

  // Terminador (até 4 zeros) + alinhamento ao byte
  const termLen = Math.min(4, totalBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(totalCw);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) {
      b = (b << 1) | bits[i * 8 + j];
    }
    out[i] = b;
  }

  for (let i = byteCount; i < totalCw; i++) {
    out[i] = (i - byteCount) % 2 === 0 ? 0xec : 0x11;
  }
  return out;
}

function interleaveBlocks(dataCw: Uint8Array, spec: VersionSpec): Uint8Array {
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;

  for (let i = 0; i < spec.g1Blocks; i++) {
    const block = dataCw.subarray(offset, offset + spec.g1Data);
    offset += spec.g1Data;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeRemainder(block, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.g2Blocks; i++) {
    const block = dataCw.subarray(offset, offset + spec.g2Data);
    offset += spec.g2Data;
    dataBlocks.push(block);
    ecBlocks.push(rsComputeRemainder(block, spec.ecPerBlock));
  }

  const maxDataLen = Math.max(spec.g1Data, spec.g2Data);
  const totalBlocks = spec.g1Blocks + spec.g2Blocks;
  const result = new Uint8Array(dataCw.length + totalBlocks * spec.ecPerBlock);
  let pos = 0;

  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < totalBlocks; b++) {
      if (col < dataBlocks[b].length) {
        result[pos++] = dataBlocks[b][col];
      }
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (let b = 0; b < totalBlocks; b++) {
      result[pos++] = ecBlocks[b][col];
    }
  }
  return result;
}

function applyMaskPredicate(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function computeFormatBits(ecLevel: QrEcLevel, mask: number): number {
  const ecBits = ecLevel === "M" ? 0b00 : 0b01;
  const data = (ecBits << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function drawFormatBits(modules: boolean[][], ecLevel: QrEcLevel, mask: number): void {
  const size = modules.length;
  const bits = computeFormatBits(ecLevel, mask);

  for (let i = 0; i <= 5; i++) {
    const dark = ((bits >>> i) & 1) !== 0;
    modules[8][i] = dark;
    modules[size - 1 - i][8] = dark;
  }
  modules[8][7] = ((bits >>> 6) & 1) !== 0;
  modules[size - 7][8] = ((bits >>> 6) & 1) !== 0;

  modules[8][8] = ((bits >>> 7) & 1) !== 0;
  modules[8][size - 8] = ((bits >>> 7) & 1) !== 0;

  modules[7][8] = ((bits >>> 8) & 1) !== 0;
  modules[8][size - 7] = ((bits >>> 8) & 1) !== 0;

  for (let i = 9; i < 15; i++) {
    const dark = ((bits >>> i) & 1) !== 0;
    modules[14 - i][8] = dark;
    modules[8][size - 15 + i] = dark;
  }
}

function evaluatePenalty(modules: boolean[][]): number {
  const size = modules.length;
  let penalty = 0;
  let darkCount = 0;

  // N1 (sequências >= 5) e N3 (padrão 1:1:3:1:1 com 4 brancos) em linhas e colunas
  for (let r = 0; r < size; r++) {
    let runRowColor = false;
    let runRowLen = 0;
    let runColColor = false;
    let runColLen = 0;

    for (let c = 0; c < size; c++) {
      const rowBit = modules[r][c];
      if (rowBit) darkCount++;

      if (c === 0 || rowBit !== runRowColor) {
        if (runRowLen >= 5) penalty += 3 + (runRowLen - 5);
        runRowColor = rowBit;
        runRowLen = 1;
      } else {
        runRowLen++;
      }

      const colBit = modules[c][r];
      if (c === 0 || colBit !== runColColor) {
        if (runColLen >= 5) penalty += 3 + (runColLen - 5);
        runColColor = colBit;
        runColLen = 1;
      } else {
        runColLen++;
      }

      // N2: blocos 2x2 da mesma cor
      if (r < size - 1 && c < size - 1) {
        if (
          rowBit === modules[r][c + 1] &&
          rowBit === modules[r + 1][c] &&
          rowBit === modules[r + 1][c + 1]
        ) {
          penalty += 3;
        }
      }

      // N3: janela deslizante de 11 módulos
      if (c <= size - 11) {
        if (
          !modules[r][c] &&
          !modules[r][c + 1] &&
          !modules[r][c + 2] &&
          !modules[r][c + 3] &&
          modules[r][c + 4] &&
          !modules[r][c + 5] &&
          modules[r][c + 6] &&
          modules[r][c + 7] &&
          modules[r][c + 8] &&
          !modules[r][c + 9] &&
          modules[r][c + 10]
        ) {
          penalty += 40;
        }
        if (
          modules[r][c] &&
          !modules[r][c + 1] &&
          modules[r][c + 2] &&
          modules[r][c + 3] &&
          modules[r][c + 4] &&
          !modules[r][c + 5] &&
          modules[r][c + 6] &&
          !modules[r][c + 7] &&
          !modules[r][c + 8] &&
          !modules[r][c + 9] &&
          !modules[r][c + 10]
        ) {
          penalty += 40;
        }
        if (
          !modules[c][r] &&
          !modules[c + 1][r] &&
          !modules[c + 2][r] &&
          !modules[c + 3][r] &&
          modules[c + 4][r] &&
          !modules[c + 5][r] &&
          modules[c + 6][r] &&
          modules[c + 7][r] &&
          modules[c + 8][r] &&
          !modules[c + 9][r] &&
          modules[c + 10][r]
        ) {
          penalty += 40;
        }
        if (
          modules[c][r] &&
          !modules[c + 1][r] &&
          modules[c + 2][r] &&
          modules[c + 3][r] &&
          modules[c + 4][r] &&
          !modules[c + 5][r] &&
          modules[c + 6][r] &&
          !modules[c + 7][r] &&
          !modules[c + 8][r] &&
          !modules[c + 9][r] &&
          !modules[c + 10][r]
        ) {
          penalty += 40;
        }
      }
    }

    if (runRowLen >= 5) penalty += 3 + (runRowLen - 5);
    if (runColLen >= 5) penalty += 3 + (runColLen - 5);
  }

  // N4: proporção de módulos escuros em relação a 50%
  const total = size * size;
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

/**
 * Codifica um texto UTF-8 em uma matriz booleana QR Code ISO/IEC 18004 (versões 1..12).
 */
export function encodeQrMatrix(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const { spec, ecLevel } = selectSpec(bytes.length);
  const version = spec.version;
  const size = 17 + 4 * version;

  const dataCw = encodeDataCodewords(bytes, spec);
  const codewords = interleaveBlocks(dataCw, spec);

  const base: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFn = (r: number, c: number, dark: boolean) => {
    base[r][c] = dark;
    isFunction[r][c] = true;
  };

  // Padrões localizadores 7x7 + separador branco de 1 módulo
  const drawFinder = (top: number, left: number) => {
    for (let dy = -1; dy <= 7; dy++) {
      const r = top + dy;
      if (r < 0 || r >= size) continue;
      for (let dx = -1; dx <= 7; dx++) {
        const c = left + dx;
        if (c < 0 || c >= size) continue;
        const inBox = dy >= 0 && dy <= 6 && dx >= 0 && dx <= 6;
        const dark =
          inBox &&
          (dy === 0 || dy === 6 || dx === 0 || dx === 6 || (dy >= 2 && dy <= 4 && dx >= 2 && dx <= 4));
        setFn(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Padrões de alinhamento (versão >= 2)
  const align = ALIGN_POSITIONS[version];
  const lastIdx = align.length - 1;
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === lastIdx) || (i === lastIdx && j === 0)) {
        continue;
      }
      const cy = align[i];
      const cx = align[j];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cy + dy, cx + dx, Math.max(Math.abs(dy), Math.abs(dx)) !== 1);
        }
      }
    }
  }

  // Padrões de temporização
  for (let i = 8; i <= size - 9; i++) {
    const dark = i % 2 === 0;
    if (!isFunction[6][i]) setFn(6, i, dark);
    if (!isFunction[i][6]) setFn(i, 6, dark);
  }

  // Módulo escuro fixo
  setFn(size - 8, 8, true);

  // Reserva da informação de formato (preenchida após escolha da máscara)
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFn(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i++) {
    setFn(size - 1 - i, 8, false);
  }

  // Informação de versão (versões 7..12)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }

  // Posicionamento dos bits de dados + ECC em zigue-zague
  let bitIdx = 0;
  const totalDataBits = codewords.length * 8;
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol--;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let d = 0; d < 2; d++) {
        const c = rightCol - d;
        if (!isFunction[r][c] && bitIdx < totalDataBits) {
          const byte = codewords[bitIdx >>> 3];
          const bit = ((byte >>> (7 - (bitIdx & 7))) & 1) !== 0;
          base[r][c] = bit;
          bitIdx++;
        }
      }
    }
    upward = !upward;
  }

  // Seleciona a máscara (0..7) de menor penalidade ISO/IEC 18004
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestModules = base;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map((row, r) =>
      row.map((val, c) => (isFunction[r][c] ? val : val !== applyMaskPredicate(mask, r, c))),
    );
    drawFormatBits(candidate, ecLevel, mask);
    const penalty = evaluatePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = candidate;
    }
  }

  return { version, size, ecLevel, modules: bestModules };
}

/** Constrói o atributo `d` SVG unificado para todos os módulos escuros com quiet zone de 4 módulos. */
export function qrMatrixToPath(matrix: QrMatrix): { viewBoxSize: number; pathData: string } {
  const viewBoxSize = matrix.size + QUIET_ZONE * 2;
  const parts: string[] = [];
  for (let r = 0; r < matrix.size; r++) {
    const row = matrix.modules[r];
    let c = 0;
    while (c < matrix.size) {
      if (!row[c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < matrix.size && row[c]) c++;
      const runLen = c - start;
      parts.push(`M${start + QUIET_ZONE} ${r + QUIET_ZONE}h${runLen}v1h-${runLen}z`);
    }
  }
  return { viewBoxSize, pathData: parts.join("") };
}

/** Gera string SVG pura com quiet zone branca (#ffffff) e módulos (#0f0f0f). */
export function qrCodeSvgString(text: string, size = 184): string {
  const matrix = encodeQrMatrix(text);
  const { viewBoxSize, pathData } = qrMatrixToPath(matrix);
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewBoxSize} ${viewBoxSize}" ` +
    `width="${size}" height="${size}" shape-rendering="crispEdges" role="img" aria-label="QR Code">` +
    `<rect width="${viewBoxSize}" height="${viewBoxSize}" fill="#ffffff"/>` +
    `<path d="${pathData}" fill="#0f0f0f"/>` +
    `</svg>`
  );
}

/** Gera data URL SVG limpa (`data:image/svg+xml;charset=utf-8,...`) sem risco de XSS. */
export function qrCodeSvgDataUrl(text: string, size = 184): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(qrCodeSvgString(text, size))}`;
}
