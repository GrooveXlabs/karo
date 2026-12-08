# Karo v0.2.0 Phase 0 — Threat Model

## 1. System Scope & Trust Boundaries

Karo operates across four trust boundaries:
1. **Operator / CLI / Desktop Renderer -> Karo Core & Main Process**
   - *Renderer (`src/renderer/`) is treated as untrusted-adjacent*: Electron runs with `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, strict CSP, and sender-frame verification (`isTrustedMainWindowUrl` in `src/main/index.ts:145-172,722-745`).
   - *CLI (`src/cli/`) & Config (`.karo/karo.scope.json`)*: operator inputs validated via Zod schemas and typed error classes (`src/errors/codes.ts`).
2. **Karo Core -> External Target Hosts & Local Subprocesses**
   - *Network Boundary*: `ScopeEngine.isTargetAllowed` (`src/core/scope/scopeEngine.ts:481`) + `validateNavigationHop` (`src/core/browser/navigationGuard.ts:32`) + `ValidatingEgressProxy` (`src/core/network/egressProxy.ts:48`) + `ScopeEngine.evaluateCommand` (`shell: false`).
   - *Filesystem Boundary*: `checkDirectoryContainment` (`fs.realpathSync` + lexical relative check) blocks `../` and symlink escapes.
3. **External Target Responses / OCR / Repos -> LLM Agent Loop**
   - *OWASP LLM01 Boundary*: Untrusted payloads are secret-redacted and wrapped in `<untrusted_target_response>` (`src/core/security/sanitizer.ts:49-54`). Models cannot self-attest verification (`verifyRunner.ts`).
4. **Secret Custody & Evidence Artifacts**
   - *Vault*: DPAPI `safeStorage` (`src/main/keyVault.ts`) and `secretRef` indirection in §10/§12.
   - *Ledger & Evidence*: `AuditLedger` SHA-256 chain + `karo-evidence/2` Ed25519 + NIST FIPS 204 ML-DSA-65 signatures.

## 2. Threat Matrix, Mitigations & Verification Hooks

| ID | Threat / Attack Path | Assets at Risk | Controls (v0.1.5 + v0.2.0) | Verification Test / Gate |
| --- | --- | --- | --- | --- |
| TM-01 | **SSRF / DNS Rebinding / Metadata Pivot** via `fix-bypass`, `cache-probe`, `secrets validate`, redirects, or OCR-extracted URLs | Cloud metadata (`169.254.169.254`), internal RFC1918 services | Scope check before socket (`ScopeEngine` + `validateNavigationHop` IP pinning), `redirect: 'error'` / manual hop guard, `ValidatingEgressProxy`, explicit `--allow-host` for §10 provider endpoints, hard-blocked metadata hosts (`scopeEngine.ts:80-87`). | `scopeEngine.test.ts`, `scopeProperty.test.ts`, `browserPolicy.test.ts`, scope-escape tests for §8/§9/§10. |
| TM-02 | **Secret Exposure in Logs, Ledger, SARIF, or Generated Regression Tests** | API keys, AWS/GCP/Stripe/GitHub tokens, `secretRef` plaintext | `redactSecrets`/`redactUrl` before log/output; §10 ledger stores `sha256` + `last4` + `provider` only; `--show-secrets` off by default; §12 tests resolve credentials via `secretRef` env lookup, never literals. | `security.test.ts`, §10 redaction & ledger tests, §12 generated test static check. |
| TM-03 | **LLM Prompt Injection (OWASP LLM01) / False Fix Attestation** | Repository integrity, false "verified" compliance claims | `<untrusted_target_response>` delimiter + tag escaping; deterministic §7 Assertion Engine (`exploit_fails`, `negative_control`, `revert_confirm`, `repeats=5`) with mandatory expected-failure matcher; zero LLM adjudication. | `agentLoop.test.ts`, `verifyRunner.test.ts`, §7 assertion tests. |
| TM-04 | **Command / Path / Argument Injection** | Host OS, files outside repo or `.karo/worktrees/<slug>` | `shell: false` everywhere (`execFile`/`spawn`), `tokenizeCommand` rejects `&&`, `||`, `;`, `|`, backticks, `$(`, redirections; absolute scanner paths only (`resolveScannerBinary`); `checkDirectoryContainment` blocks symlinks & traversal. | `scannerRunner.test.ts`, `worktreeManager.test.ts`, `agentLoop.test.ts`. |
| TM-05 | **Electron IPC Spoofing / Channel Mismatch / Frozen-Page Secret Leak** | Desktop host, KeyVault, target credentials in DOM | `ipcMain.handle` checks `sender === mainWindow.webContents`, `mainFrame`, `isTrustedMainWindowUrl`; fix `karo:findings` -> `karo:findings-changed` (`src/main/index.ts:821`); CDP script freeze + DOM masking before screenshots; `karo-target` isolated partition. | `ssrfElectron.test.ts`, `maskTargets.test.ts`, IPC contract test. |
| TM-06 | **Evidence / Audit Ledger Tampering or PQC Downgrade** | Audit trail, signed evidence bundles | Append-only SHA-256 hash chain in `audit.jsonl`; `karo-evidence/2` domain-separated `KARO-EVIDENCE-V2\n` Ed25519 + ML-DSA-65 signatures; rejects missing `manifest.pqc.sig`, symlinks, unlisted files, traversal. | `auditLedger.test.ts`, `evidenceBundle.test.ts`, `evidencePqcAndCompliance.test.ts`, independent ML-DSA-65 verifier. |
| TM-07 | **Active Probe / Bypass / Secret Validation Runaway (DoS / Unbounded Cost)** | Target availability, CI runner time/memory | Central §15 budgets (`30s` assertion, `120s` bypass sweep / max 40 variants, `3` cache probes/path, `5s` concurrency-2 secret probe, `10s` generated test, `5m` `verify --all`), `AbortSignal` kill switch (exit `5`), `karo resume <runId>`. | Budget & kill-switch tests, §15 performance budget tests. |
| TM-08 | **Symlink / Human-Edit Clobbering in Generated Tests or Migrations** | Engineer-authored tests, `.karo` config/SQLite | §12 `karo:generated` hash check + `karo:superseded` non-destructive fallback (ADR-003); `karo migrate` creates atomic backup before modifying config/DB (ADR-005). | §12 regeneration preservation test, §6 migration backup/rollback test. |
| TM-09 | **Supply Chain / Dependency Confusion / Postinstall Execution** | Build & CI environments | Pinned Node LTS (`>=22`), dependency budget, zero postinstall network scripts, `npm audit --omit=dev --audit-level=moderate`, lockfile integrity, `dependency-cruiser` layer boundaries. | `npm audit`, `dependency-cruiser`, lockfile & bundle integrity tests. |

## 3. Residual Risks & Explicit Exclusions (§18)
- **Host compromise prior to export**: Evidence signatures prove post-export tamper resistance, not pre-export host integrity (keys live under `.karo/keys/` with `0o600`).
- **Out-of-Scope (§18)**: Karo does not run an OOB callback server, autonomous race engine, HTTP desync fuzzer, GraphQL field-diff engine, chain graph, WAF mutation search, `karo mcp`, merge-to-main button, or standalone IDOR prober beyond §8–§12.
