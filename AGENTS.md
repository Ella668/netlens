# NetLens Release & Packaging Convention

- When releasing or updating NetLens to GitHub, always sync the packaged macOS DMG to GitHub Releases (`Ella668/netlens`) under tag `v<version>` with asset filename `netlens-<version>-arm64.dmg` (run `bun run release`, or `bun run build` + `bash scripts/release.sh --skip-build`).
- Update `site/index.html` in sync with every release: version (`v<version>`), GitHub Release download URL (`https://github.com/Ella668/netlens/releases/download/v<version>/netlens-<version>-arm64.dmg`), DMG size in MiB (`bytes / 1048576`, 1 decimal place), and SHA-256 checksum.
- Keep `version` in `mygo.config.ts` and `.sidebar-ver` in `src/main.ts` synchronized.
- Never commit `build/` or `dist/` build artifacts into git.
