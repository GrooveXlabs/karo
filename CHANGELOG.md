# Changelog

All notable changes to Karo follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-09

### Added
- **Multi-Assertion Verification (`src/core/verify/assertionEngine.ts`):** `exploit_fails` (5 repeats), `negative_control`, `revert_confirm` (detached `HEAD` worktree), `targeted_suite`, `build`, `typecheck`, `coverage_delta`, rejecting crash `500` and empty `404` false-verified results.
- **Fix-Bypass Sweep Engine (`src/core/bypass/`):** Deterministic 10-transform ordered bypass suite (`version_swap` -> `bulk_sibling`), content-hash IDs, raw path preservation, service fingerprinting, redirect re-scoping, and `verified -> partial` downgrade.
- **Cache Deception & Poisoning Probes (`src/core/cache/`):** `karo cache-probe` capped at `3` sequences per path with ephemeral benign canaries, cache-busters, conservative poisoning vs reflection classification, and purge guidance.
- **Validated Secret Triage (`src/core/secrets/`):** `16` secret detectors, SHA-256 deduplication, zero raw secret persistence, allowlist verification hosts, offline-by-default safety, and `SecretValidatorPlugin` conformance support.
- **Changed-File Impact Scan (`src/core/impact/`):** `git diff --name-status -M` parser, reverse importer walk (cap `50`), endpoint extraction, targeted test mapping, and strict `coverage_gap` detection.
- **Permanent Hermetic Regression Tests (`src/core/regression/`):** `karo/regression/<slug>.test.<ext>` generation (`vitest`/`jest`/`node:test`) with `karo:generated` body hashes, `secretRef` env isolation, `--force` human-edit safeguard, and `karo:superseded` preservation.
- **SARIF 2.1.0 & CI Policy Gate (`src/core/interop/`):** Two-way schema-verified SARIF (`helpUri`, `codeFlows`, `partialFingerprints`, `baselineState`) and `karo gate` exit codes `0`–`5`.
- **Usability & Longevity (`src/cli/ux.ts`, `src/core/i18n/catalog.ts`, `src/core/config/configMigration.ts`):** Zero-config `karo scan .`, interactive `karo init`, cross-platform `karo doctor`, `karo explain`, `karo wizard`, `karo status`, `karo migrate`, `karo resume`, shell completions, `--json`/`--sarif`/`--porcelain`/`--quiet`/`--no-color`, desktop ARIA/keyboard/high-contrast/reduced-motion accessibility, `dependency-cruiser`, readability checks, StrykerJS mutation threshold (`>= 80%`), SLSA provenance script, and Pure Apache-2.0 governance files.

### Fixed
- Desktop IPC channel mismatch in `src/main/index.ts` (`'karo:findings'` -> `'karo:findings-changed'`).
- Ledger-anchored bundling of `.karo/{bypass,cache,secrets,impact}` artifacts inside `createEvidenceBundle`.

## [0.1.5] - Previous Foundation
- ScopeEngine (33 rules), loopback `ValidatingEgressProxy`, isolated Electron `WebContentsView`, DPAPI KeyVault, worktree patching, verification state machine, SHA-256 audit ledger, Ed25519 + NIST ML-DSA-65 bundles, 7 sandboxed scanner presets, PQC repo/TLS auditor, and Whole-Doc OCR ingestion.
