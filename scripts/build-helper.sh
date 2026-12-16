#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/resources/darwin-arm64"
mkdir -p "$OUT_DIR"

swiftc -O \
  -framework CoreWLAN \
  -framework CoreLocation \
  -framework Foundation \
  "$ROOT_DIR/helper/wifi_scanner.swift" \
  -o "$OUT_DIR/netlens-wifi"

chmod +x "$OUT_DIR/netlens-wifi"
echo "Built $OUT_DIR/netlens-wifi"
