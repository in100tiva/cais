#!/usr/bin/env bash
set -euo pipefail

REPO="${CAIS_REPO:-in100tiva/cais}"
BIN_PATH="${CAIS_BIN:-/usr/local/bin/cais}"
DATA_DIR="${CAIS_DATA:-/var/lib/cais}"
VERSION="${CAIS_VERSION:-latest}"

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
  echo "erro: sistema operacional não suportado ($OS); apenas Linux." >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
  *) echo "erro: arquitetura não suportada ($(uname -m))." >&2; exit 1 ;;
esac

ASSET="cais-linux-${ARCH}"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Baixando ${ASSET} (${VERSION}) de ${REPO}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_LINE="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?${ASSET}$" "${TMP_DIR}/SHA256SUMS" || true)"
if [ -z "$EXPECTED_LINE" ]; then
  echo "erro: checksum para ${ASSET} não encontrado em SHA256SUMS." >&2
  exit 1
fi

(cd "$TMP_DIR" && printf '%s\n' "$EXPECTED_LINE" | sha256sum -c -)

install -d -m 0755 "$(dirname "$BIN_PATH")"
install -m 0755 "${TMP_DIR}/${ASSET}" "${BIN_PATH}.tmp.$$"
mv -f "${BIN_PATH}.tmp.$$" "$BIN_PATH"

install -d -m 0700 "$DATA_DIR"
"$BIN_PATH" install-systemd --data-dir "$DATA_DIR" --bin "$BIN_PATH"

echo "Instalação concluída. Inicie com: systemctl enable --now cais cais-proxy"
