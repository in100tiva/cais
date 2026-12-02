import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const srcDir = path.join(webDir, "src");
const stylesPath = path.join(srcDir, "styles.css");

const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs"]);

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (SOURCE_EXTS.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
  return results;
}

let hasError = false;

// (a) Nenhum controle nativo de seleção em web/src/
const selectHits = [];
for (const file of walkFiles(srcDir)) {
  const content = fs.readFileSync(file, "utf8");
  const lines = content.split("\n");
  lines.forEach((line, idx) => {
    if (/<select(?=$|[\s/>])/i.test(line)) {
      selectHits.push(`${path.relative(webDir, file)}:${idx + 1}`);
    }
  });
}

if (selectHits.length > 0) {
  console.error(
    `[ui] Encontrada(s) ${selectHits.length} ocorrência(s) proibida(s) de controle nativo:\n  - ${selectHits.join("\n  - ")}`,
  );
  hasError = true;
}

// (b) e (c) Validação de paleta monocromática e acessibilidade em styles.css
if (!fs.existsSync(stylesPath)) {
  console.error(`[ui] Arquivo ausente: ${stylesPath}`);
  hasError = true;
} else {
  const css = fs.readFileSync(stylesPath, "utf8");
  if (/#3b82f6/i.test(css)) {
    console.error("[ui] Cor proibida #3b82f6 encontrada em src/styles.css.");
    hasError = true;
  }
  if (!/prefers-reduced-motion/i.test(css)) {
    console.error("[ui] Regra prefers-reduced-motion ausente em src/styles.css.");
    hasError = true;
  }
}

if (hasError) {
  process.exit(1);
}

console.log("[ui] OK: 0 seletores nativos em src/, 0 #3b82f6 e prefers-reduced-motion presente.");
