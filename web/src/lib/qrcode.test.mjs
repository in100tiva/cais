import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  encodeQrMatrix,
  qrCodeSvgDataUrl,
  qrCodeSvgString,
  qrMatrixToPath,
} from "./qrcode.ts";

function assertFinderPattern(modules, top, left) {
  for (let dr = 0; dr < 7; dr++) {
    for (let dc = 0; dc < 7; dc++) {
      const expected =
        dr === 0 ||
        dr === 6 ||
        dc === 0 ||
        dc === 6 ||
        (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
      assert.equal(
        modules[top + dr][left + dc],
        expected,
        `Módulo finder inválido em (${top + dr}, ${left + dc})`,
      );
    }
  }
}

function assertSeparators(modules, size) {
  // Separador branco do canto superior esquerdo
  for (let i = 0; i <= 7; i++) {
    assert.equal(modules[7][i], false, `Separador TL horizontal em (7, ${i})`);
    assert.equal(modules[i][7], false, `Separador TL vertical em (${i}, 7)`);
  }
  // Separador branco do canto superior direito
  for (let i = 0; i <= 7; i++) {
    assert.equal(modules[7][size - 8 + i], false, `Separador TR horizontal em (7, ${size - 8 + i})`);
    assert.equal(modules[i][size - 8], false, `Separador TR vertical em (${i}, ${size - 8})`);
  }
  // Separador branco do canto inferior esquerdo
  for (let i = 0; i <= 7; i++) {
    assert.equal(modules[size - 8][i], false, `Separador BL horizontal em (${size - 8}, ${i})`);
    assert.equal(modules[size - 8 + i][7], false, `Separador BL vertical em (${size - 8 + i}, 7)`);
  }
}

function decodeFormatInfo(modules) {
  let bits = 0;
  for (let i = 0; i <= 5; i++) bits |= (modules[8][i] ? 1 : 0) << i;
  bits |= (modules[8][7] ? 1 : 0) << 6;
  bits |= (modules[8][8] ? 1 : 0) << 7;
  bits |= (modules[7][8] ? 1 : 0) << 8;
  for (let i = 9; i < 15; i++) bits |= (modules[14 - i][8] ? 1 : 0) << i;
  const unmasked = bits ^ 0x5412;
  const ecBits = (unmasked >>> 13) & 0b11;
  const mask = (unmasked >>> 10) & 0b111;
  // Verifica resto BCH(15,5) == 0
  let rem = unmasked;
  for (let bit = 14; bit >= 10; bit--) {
    if ((rem >>> bit) & 1) {
      rem ^= 0x537 << (bit - 10);
    }
  }
  assert.equal(rem, 0, "Síndrome BCH(15,5) da informação de formato deve ser 0");
  return { ecBits, mask };
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: throw new Error(`Máscara inválida ${mask}`);
  }
}

function buildFunctionMask(version, size) {
  const fn = Array.from({ length: size }, () => Array(size).fill(false));
  const mark = (r, c) => {
    if (r >= 0 && r < size && c >= 0 && c < size) fn[r][c] = true;
  };
  for (const [top, left] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) mark(top + dy, left + dx);
    }
  }
  const alignTable = [
    [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
    [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58],
  ];
  const align = alignTable[version];
  const last = align.length - 1;
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) mark(align[i] + dy, align[j] + dx);
      }
    }
  }
  for (let i = 8; i <= size - 9; i++) {
    mark(6, i);
    mark(i, 6);
  }
  mark(size - 8, 8);
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      mark(8, i);
      mark(i, 8);
    }
  }
  for (let i = 0; i < 8; i++) mark(8, size - 1 - i);
  for (let i = 0; i < 7; i++) mark(size - 1 - i, 8);
  if (version >= 7) {
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      mark(a, b);
      mark(b, a);
    }
  }
  return fn;
}

function readRawCodewords(matrix) {
  const { version, size, modules } = matrix;
  const { mask } = decodeFormatInfo(modules);
  const fn = buildFunctionMask(version, size);
  const bits = [];
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol--;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let d = 0; d < 2; d++) {
        const c = rightCol - d;
        if (!fn[r][c]) {
          bits.push(modules[r][c] !== maskBit(mask, r, c) ? 1 : 0);
        }
      }
    }
    upward = !upward;
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    bytes.push(b);
  }
  return bytes;
}

describe("encodeQrMatrix & SVG generator (ISO/IEC 18004)", () => {
  it("gera matriz válida com finder 7x7 nos 3 cantos e separadores para URI otpauth curta", () => {
    const uri = "otpauth://totp/Cais:dev@cais.local?secret=JBSWY3DPEHPK3PXP&issuer=Cais";
    const qr = encodeQrMatrix(uri);

    assert.equal(qr.ecLevel, "M");
    assert.ok(qr.version >= 1 && qr.version <= 12);
    assert.equal(qr.size, 17 + 4 * qr.version);
    assert.equal(qr.modules.length, qr.size);

    assertFinderPattern(qr.modules, 0, 0);
    assertFinderPattern(qr.modules, 0, qr.size - 7);
    assertFinderPattern(qr.modules, qr.size - 7, 0);
    assertSeparators(qr.modules, qr.size);
    assert.equal(qr.modules[qr.size - 8][8], true, "Módulo escuro fixo ausente");

    // Verifica padrão de temporização na linha 6 e coluna 6
    for (let i = 8; i <= qr.size - 9; i++) {
      assert.equal(qr.modules[6][i], i % 2 === 0);
      assert.equal(qr.modules[i][6], i % 2 === 0);
    }

    const { ecBits } = decodeFormatInfo(qr.modules);
    assert.equal(ecBits, 0b00, "Nível M esperado no format info");
  });

  it("escolhe versão maior até v12 para URI otpauth longa com UTF-8 e preserva integridade dos bits", () => {
    const longUri =
      "otpauth://totp/Cais%20Produ%C3%A7%C3%A3o:joao.silva.organizacao.muito.longa@empresa-exemplo.com.br" +
      "?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U&issuer=Cais%20PaaS%20Infraestrutura&algorithm=SHA1&digits=6&period=30";
    const qr = encodeQrMatrix(longUri);

    assert.ok(qr.version >= 7 && qr.version <= 12, `Versão obtida: ${qr.version}`);
    assertFinderPattern(qr.modules, 0, 0);
    assertFinderPattern(qr.modules, 0, qr.size - 7);
    assertFinderPattern(qr.modules, qr.size - 7, 0);
    assertSeparators(qr.modules, qr.size);

    const codewords = readRawCodewords(qr);
    assert.ok(codewords.length >= 196);
  });

  it("decodifica os bytes UTF-8 de volta exatamente como entraram (bloco único v3-M e 2 blocos v4-M)", () => {
    const shortUri = "otpauth://totp/Cais?secret=JBSWY3DPEHPK";
    const qrShort = encodeQrMatrix(shortUri);
    assert.equal(qrShort.version, 3);
    const cwShort = readRawCodewords(qrShort);
    const bitStrShort = cwShort.map((b) => b.toString(2).padStart(8, "0")).join("");
    assert.equal(bitStrShort.slice(0, 4), "0100");
    const lenShort = parseInt(bitStrShort.slice(4, 12), 2);
    const bytesShort = new Uint8Array(lenShort);
    for (let i = 0; i < lenShort; i++) {
      bytesShort[i] = parseInt(bitStrShort.slice(12 + i * 8, 20 + i * 8), 2);
    }
    assert.equal(new TextDecoder().decode(bytesShort), shortUri);

    // 48 bytes -> versão 4 M (2 blocos intercalados de 32 bytes de dados cada)
    const uri4 = "otpauth://totp/Cais:a@b.co?secret=JBSWY3DPEHPK3PXP";
    const qr4 = encodeQrMatrix(uri4);
    assert.equal(qr4.version, 4);
    const cw4 = readRawCodewords(qr4);
    const deinterleaved = [];
    for (let i = 0; i < 64; i += 2) deinterleaved.push(cw4[i]);
    for (let i = 1; i < 64; i += 2) deinterleaved.push(cw4[i]);
    const bitStr4 = deinterleaved.map((b) => b.toString(2).padStart(8, "0")).join("");
    assert.equal(bitStr4.slice(0, 4), "0100");
    const len4 = parseInt(bitStr4.slice(4, 12), 2);
    const bytes4 = new Uint8Array(len4);
    for (let i = 0; i < len4; i++) {
      bytes4[i] = parseInt(bitStr4.slice(12 + i * 8, 20 + i * 8), 2);
    }
    assert.equal(new TextDecoder().decode(bytes4), uri4);
  });

  it("faz fallback automático de M para L quando payload precisa da faixa 291..367 bytes", () => {
    const payload = `otpauth://totp/Cais:${"a".repeat(285)}@cais.io?secret=JBSWY3DPEHPK3PXP`;
    const qr = encodeQrMatrix(payload);
    assert.equal(qr.version, 12);
    assert.equal(qr.ecLevel, "L");
    const { ecBits } = decodeFormatInfo(qr.modules);
    assert.equal(ecBits, 0b01, "Nível L esperado após fallback");
  });

  it("rejeita payloads acima do limite da versão 12 L", () => {
    assert.throws(() => encodeQrMatrix("x".repeat(400)), /capacidade máxima/i);
  });

  it("gera SVG limpo com quiet zone branca (#ffffff) de 4 módulos e módulos #0f0f0f", () => {
    const uri = "otpauth://totp/Cais:teste@cais.dev?secret=JBSWY3DPEHPK3PXP&issuer=Cais";
    const qr = encodeQrMatrix(uri);
    const expectedViewBox = qr.size + 8;
    const { viewBoxSize, pathData } = qrMatrixToPath(qr);

    assert.equal(viewBoxSize, expectedViewBox);
    assert.ok(pathData.startsWith("M4 4h7v1h-7z"), "Primeiro módulo escuro deve começar após quiet zone (4,4)");

    const svg = qrCodeSvgString(uri, 184);
    assert.ok(svg.includes(`viewBox="0 0 ${expectedViewBox} ${expectedViewBox}"`));
    assert.ok(svg.includes(`width="184" height="184"`));
    assert.ok(svg.includes(`<rect width="${expectedViewBox}" height="${expectedViewBox}" fill="#ffffff"/>`));
    assert.ok(svg.includes(`fill="#0f0f0f"`));
    assert.equal(svg.includes("<script"), false);

    const dataUrl = qrCodeSvgDataUrl(uri, 184);
    assert.ok(dataUrl.startsWith("data:image/svg+xml;charset=utf-8,"));
    assert.ok(decodeURIComponent(dataUrl.slice("data:image/svg+xml;charset=utf-8,".length)).includes("<svg"));
  });
});
