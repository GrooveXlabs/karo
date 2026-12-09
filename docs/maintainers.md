# Karo Maintainers & Release Playbook

This guide enables any maintainer who inherits Karo to validate, build, audit, and cut a release without relying on implicit tribal knowledge.

## 1. Environment & Dependency Discipline

- **Pinned Runtime:** Node.js `24.0.0+` LTS (`.nvmrc`, `package.json#engines`).
- **Clean Install Only:** Always run `npm ci` so `package-lock.json` integrity hashes are enforced.
- **Provenance & Vulnerability Gate:**
  ```bash
  npm audit --omit=dev --audit-level=moderate
  ```
- **Deprecation Window (`§6.1`):** Any breaking CLI flag, config key, JSON/SARIF field, or plugin signature change requires `2` minor versions of deprecation notice via runtime warnings before removal in a major release (`DEPRECATION_WINDOW_MINORS = 2` in `src/core/config/configMigration.ts`).

## 2. Mandatory Pre-Release Verification Gate

Every check below must exit `0` on a clean working tree:

```bash
npm run typecheck
npm run lint:boundaries
npm run lint:readability
npm run build:schemas
npm test
npm run build
npm run build:provenance
npm run test:mutation
```

Verify standalone CLI artifact execution outside `node_modules` dev tools:

```bash
node out/cli/index.js --version
node out/cli/index.js doctor
node out/cli/index.js scan .
```

## 3. Release Cutting Procedure

1. Update version across **all three synced locations** (`package.json#version`, `src/shared/version.ts#KARO_VERSION`, and top entry in `CHANGELOG.md`). Verify `test/version.test.ts` passes cleanly.
2. Run `npm run build:schemas -- --write` if any Zod config/findings/SARIF schema changed, then re-run `npm run build:schemas` to confirm `0` drift.
3. Commit release prep on release branch, push PR, verify `.github/workflows/ci.yml` passes across Linux, macOS, and Windows.
4. Merge, tag `vX.Y.Z`, and push the tag (`git push origin vX.Y.Z`). `.github/workflows/release.yml` automatically builds `out/cli/index.js`, runs tests, generates `dist/SHA256SUMS.txt` + `dist/karo-provenance.slsa.json`, and creates the GitHub Release.
5. Verify SLSA provenance & Ed25519/ML-DSA-65 evidence bundle output independently using `node:crypto`.

> **Signing note (`docs/deviations.md` DEV-06):** Windows Authenticode kernel/OV signing certificates are intentionally omitted in OSS distribution builds; cryptographic integrity relies on SLSA provenance, SHA-256 checksums, and hybrid ML-DSA-65 evidence signing.
