import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const localesDir = path.resolve(__dirname, "../src/i18n/locales");
const REQUIRED_LOCALES = ["pt-BR", "en", "zh-CN", "hi", "es", "fr"];

function extractVars(str) {
  const vars = new Set();
  const re = /\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    vars.add(m[1]);
  }
  return [...vars].sort();
}

let hasError = false;
const parsed = {};

for (const code of REQUIRED_LOCALES) {
  const filePath = path.join(localesDir, `${code}.json`);
  if (!fs.existsSync(filePath)) {
    console.error(`[i18n] Arquivo obrigatório ausente: ${filePath}`);
    hasError = true;
    continue;
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    console.error(`[i18n] JSON inválido em ${code}.json: ${err.message}`);
    hasError = true;
    continue;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    console.error(`[i18n] ${code}.json deve ser um objeto chave->string`);
    hasError = true;
    continue;
  }
  for (const [k, v] of Object.entries(data)) {
    if (typeof v !== "string" || v.trim() === "") {
      console.error(`[i18n] Valor inválido ou vazio em ${code}.json -> "${k}"`);
      hasError = true;
    }
  }
  parsed[code] = data;
}

if (!parsed["pt-BR"]) {
  process.exit(1);
}

const baseKeys = new Set(Object.keys(parsed["pt-BR"]));

for (const code of REQUIRED_LOCALES) {
  if (!parsed[code] || code === "pt-BR") continue;
  const keys = new Set(Object.keys(parsed[code]));
  const missing = [...baseKeys].filter((k) => !keys.has(k));
  const extra = [...keys].filter((k) => !baseKeys.has(k));

  if (missing.length > 0) {
    console.error(`[i18n] ${code}.json faltam ${missing.length} chave(s): ${missing.slice(0, 10).join(", ")}`);
    hasError = true;
  }
  if (extra.length > 0) {
    console.error(`[i18n] ${code}.json sobram ${extra.length} chave(s): ${extra.slice(0, 10).join(", ")}`);
    hasError = true;
  }
  for (const k of baseKeys) {
    if (!keys.has(k)) continue;
    const baseVars = extractVars(parsed["pt-BR"][k]);
    const targetVars = extractVars(parsed[code][k]);
    if (baseVars.join(",") !== targetVars.join(",")) {
      console.error(
        `[i18n] Variáveis inconsistentes em ${code}.json "${k}": esperado [${baseVars.join(", ")}], obtido [${targetVars.join(", ")}]`,
      );
      hasError = true;
    }
  }
}

if (hasError) {
  process.exit(1);
}

console.log(`[i18n] OK: ${REQUIRED_LOCALES.length} idiomas validados com ${baseKeys.size} chaves idênticas.`);
