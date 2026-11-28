#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
PKG_DIR="${ROOT_DIR}/fnos-pkg"

echo "=== 1. Build static linux/amd64 ipr-client ==="
(cd "${ROOT_DIR}" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ipr-client ./cmd/client)

echo "=== 2. Copy binary into fnos-pkg/app/bin ==="
mkdir -p "${PKG_DIR}/app/bin"
cp "${ROOT_DIR}/ipr-client" "${PKG_DIR}/app/bin/ipr-client"
chmod 755 "${PKG_DIR}/app/bin/ipr-client" "${PKG_DIR}/cmd/"*

echo "=== 3. Build .fpk via official fnpack 1.2.3 ==="
rm -f "${ROOT_DIR}/ipredirector.fpk" "${ROOT_DIR}/ipredirector-1.0.0-x86.fpk" "${ROOT_DIR}/ipredirector-1.0.1-x86.fpk" "${ROOT_DIR}/ipredirector-1.1.0-x86.fpk"
(cd "${ROOT_DIR}" && ./fnpack build --directory "${PKG_DIR}")

if [ -f "${ROOT_DIR}/ipredirector.fpk" ]; then
  mv "${ROOT_DIR}/ipredirector.fpk" "${ROOT_DIR}/ipredirector-1.1.0-x86.fpk"
fi

ls -lh "${ROOT_DIR}/ipredirector-1.1.0-x86.fpk"
tar -tzf "${ROOT_DIR}/ipredirector-1.1.0-x86.fpk"
