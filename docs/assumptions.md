# Karo v0.2.0 Phase 0 — Assumptions Ledger

All assumptions below are anchored to verified `file:line` citations in `v0.1.5` or marked `// VERIFY:` where they require automated test verification during v0.2.0 implementation.

## A1. Runtime & Cryptography Assumptions
1. **Node LTS Native Primitives**: Karo runs on Node `>=22` (verified on `24.14.0` with OpenSSL `3.5.5`), providing native `node:sqlite` (`DatabaseSync`) and native `node:crypto` `ml-dsa-65` / `ml-kem-768` (`src/core/demo/showcaseDemo.ts:4,16-22,47-62`; `src/core/evidence/pqcSigning.ts:15-22`; `package.json:15`).
2. **Evidence Signing Keys**: Engagement keys live at `.karo/keys/evidence.key` (32-byte Ed25519 seed) and `.karo/keys/evidence.pqc.key` (ML-DSA-65 PKCS#8 PEM), written with `0o600` (`src/core/evidence/evidenceBundle.ts:157-178`; `src/core/evidence/pqcSigning.ts:34-66`).
3. **Standalone CLI Bundle Compatibility**: `vite.cli.config.ts:15-29` externalizes `/^node:/`, `'electron'`, `'@noble/ed25519'`, `'zod'`. Any new runtime dependency added to `dependencies` in `package.json` MUST either be bundled or listed in `rollupOptions.external` and tested against `node out/cli/index.js` (`// VERIFY: test standalone out/cli/index.js execution in CI/tests`).

## A2. Scope, Network & Egress Assumptions
4. **Scope-Before-Socket Invariant**: Every HTTP/HTTPS navigation, header audit, TLS PQC probe, verification HTTP PoC, and scanner target passes `ScopeEngine.isTargetAllowed` and/or `validateNavigationHop` before opening a socket (`src/core/scope/scopeEngine.ts:481-556`; `src/core/browser/navigationGuard.ts:32-102`; `src/core/network/egressProxy.ts:180,278`).
5. **Private / Loopback Opt-In**: Loopback (`127.0.0.1`, `::1`, `localhost`) and RFC1918 ranges are blocked unless `allowPrivateNetwork: true` OR explicitly listed in `allowedTargets`; cloud metadata IPs (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, etc.) are hard-blocked regardless (`src/core/scope/scopeEngine.ts:80-87,490-498,512-521`).
6. **Zero Network in Unit Tests**: Existing 101 Vitest tests execute offline using dependency-injected `fetchFn`, `dnsLookup`, `scannerExec`, or ephemeral `127.0.0.1` servers (`src/core/karoRuntime.ts:251,294,455,479-480`; `test/browserPolicy.test.ts`; `test/verifyRunner.test.ts`). All v0.2.0 unit tests for §8, §9, §10 MUST remain 100% offline.

## A3. Storage, Config & State Assumptions
7. **Dual Storage Sync**: `findingsSqliteStore.ts` stores findings & verification history in `.karo/karo.sqlite` (`WAL` mode + `busy_timeout = 5000`) and mirrors `.karo/findings.json` atomically (`src/core/agent/findingsSqliteStore.ts:17-45,123-134`; `src/core/agent/findingsStore.ts:41-73`).
8. **Current Config Schema**: `ScopeConfigSchema` uses `version: z.literal(1)` (`src/shared/schemas.ts:72-88`), whereas `findingsSqliteStore.ts:82` stores `'schema_version' = '1'` in `store_meta`. v0.2.0 config versioning (`schemaVersion` + `karo migrate`) MUST support upgrading existing v1 `.karo/karo.scope.json` files without data loss (`// VERIFY: migration round-trip test with backup`).
9. **Audit Ledger Append-Only**: `AuditLedger.append` reads the last line of `.karo/audit.jsonl`, computes `prevHash` -> `entryHash`, and fails closed by throwing on write error (`src/core/audit/auditLedger.ts:41-65`). Concurrent multi-worker appends in a single process MUST serialize cleanly (`// VERIFY: concurrent append test if parallel workers share one ledger`).

## A4. Verification & Electron Desktop Assumptions
10. **No LLM Self-Attestation**: `VerificationStatusSchema` currently supports `'open' | 'patched' | 'verified' | 'regression'` (`src/shared/schemas.ts:119`). Extending this with `'asserting' | 'partial' | 'inconclusive'` for §7 MUST remain backwards-compatible with existing stored findings and playbooks (`// VERIFY: legacy finding deserialization test`).
11. **Desktop IPC Findings Event Mismatch**: `src/main/index.ts:821` emits `'karo:findings'` while `src/preload/index.ts:53` subscribes to `'karo:findings-changed'`. Fixing line 821 to emit `'karo:findings-changed'` restores real-time UI updates after `karo:verify-finding` (`// VERIFY: IPC contract test`).
12. **Worktree Requirements**: `WorktreeManager.createFixWorktree` requires the workspace to be a Git repository with at least one commit (`HEAD`) (`src/core/git/worktreeManager.ts:64-71`). Non-git directories fall back to read-only/repo scan without worktrees (`// VERIFY: karo scan . on non-git dir`).
13. **Windows Compatibility**: `scannerRunner.ts:118-124` kills process trees using absolute `%SystemRoot%\System32\taskkill.exe` on `win32` and `process.kill(-pid, 'SIGKILL')` on POSIX. New subprocess callers MUST use `shell: false` and handle `EPERM`/`EBUSY` on Windows rename/delete (`src/core/agent/findingsStore.ts:51-62`).
