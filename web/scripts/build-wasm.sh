#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${WEB_DIR}/.." && pwd)"

OUT_DIR="${WEB_DIR}/public/wasm"
mkdir -p "${OUT_DIR}"

cd "${REPO_ROOT}"
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/qanary.wasm" ./cmd/wasm

GOROOT="$(go env GOROOT)"
if [[ -f "${GOROOT}/lib/wasm/wasm_exec.js" ]]; then
  WASM_EXEC="${GOROOT}/lib/wasm/wasm_exec.js"
elif [[ -f "${GOROOT}/misc/wasm/wasm_exec.js" ]]; then
  WASM_EXEC="${GOROOT}/misc/wasm/wasm_exec.js"
else
  echo "error: wasm_exec.js not found under ${GOROOT}" >&2
  exit 1
fi

cp "${WASM_EXEC}" "${OUT_DIR}/wasm_exec.js"
echo "Built ${OUT_DIR}/qanary.wasm and copied ${WASM_EXEC}"
