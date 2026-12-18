#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SKIP_BUILD=false
for arg in "$@"; do
  case "$arg" in
    --skip-build)
      SKIP_BUILD=true
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

VERSION="$(sed -nE 's/^[[:space:]]*version:[[:space:]]*"([^"]+)".*/\1/p' mygo.config.ts | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "Failed to read version from mygo.config.ts" >&2
  exit 1
fi

if [[ "$SKIP_BUILD" != true ]]; then
  bun run build
fi

SRC_DMG="build/darwin-arm64/NetLens ${VERSION} arm64.dmg"
if [[ ! -f "$SRC_DMG" ]]; then
  echo "Missing built DMG: $SRC_DMG" >&2
  exit 1
fi

ASSET_NAME="netlens-${VERSION}-arm64.dmg"
ASSET_PATH="build/darwin-arm64/${ASSET_NAME}"
cp "$SRC_DMG" "$ASSET_PATH"

BYTES="$(stat -f '%z' "$ASSET_PATH")"
SIZE_MB="$(awk -v b="$BYTES" 'BEGIN { printf "%.1f", b / 1048576 }')"
SHA256="$(shasum -a 256 "$ASSET_PATH" | awk '{print $1}')"
TAG="v${VERSION}"

if gh release view "$TAG" >/dev/null 2>&1; then
  gh release upload "$TAG" "$ASSET_PATH" --clobber
else
  NOTES=$(cat <<EOF
## NetLens ${TAG}

- **macOS 14+ (Apple Silicon arm64)**: \`${ASSET_NAME}\` (${SIZE_MB} MB)
- **SHA-256**: \`${SHA256}\`

### 首次打开提示（Ad-hoc 签名）
若拖入「应用程序」后首次打开提示“无法验证开发者”，请在终端运行：
\`\`\`bash
xattr -cr /Applications/NetLens.app
\`\`\`
EOF
)
  gh release create "$TAG" "$ASSET_PATH" \
    --title "NetLens ${TAG}" \
    --notes "$NOTES"
fi

REPO_URL="$(gh repo view --json url -q .url)"
echo "Release URL: ${REPO_URL}/releases/tag/${TAG}"
echo "Download URL: ${REPO_URL}/releases/download/${TAG}/${ASSET_NAME}"
echo "Size: ${SIZE_MB} MB (${BYTES} bytes)"
echo "SHA-256: ${SHA256}"
