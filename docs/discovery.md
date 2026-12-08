# Karo v0.2.0 Phase 0 — Repository Discovery (`v0.1.5` Ground Truth)

Verified against `D:\Bhaaratxa\karo` at commit `44cc492` on branch `release/v0.2.0` (branched from `main`). Every file path and symbol below was directly read and verified.

## 1. Runtime & Build Tooling

- **Node / OpenSSL / Toolchain**: Node `24.14.0`, OpenSSL `3.5.5`, TypeScript `7.0.2`, Vite `8.3.8`, Vitest `5.1.2`, Electron `45.5.0` (`package.json`, `node out/cli/index.js doctor`).
- **Build Configurations**:
  - `electron.vite.config.ts` — builds `main`, `preload` (CJS), and `renderer` (React 19 + Tailwind CSS 3.4).
  - `vite.cli.config.ts` — builds standalone zero-Electron ESM CLI bundle `out/cli/index.js` (`target: 'node22'`, externals `/^node:/`, `'electron'`, `'@noble/ed25519'`, `'zod'`).
  - `tsconfig.node.json` & `tsconfig.web.json` — `strict: true`, `noUncheckedIndexedAccess: true`. `tsconfig.node.json` includes `src/{shared,core,cli,main,preload}/**/*.ts` and `test/**/*.ts`.
  - `vitest.config.ts` — `environment: 'node'`, `include: ['test/**/*.test.ts']`, `testTimeout: 30_000`.
  - `electron-builder.yml` — Windows x64 NSIS + Portable targets (`appId: com.bhaaratxa.karo`).
- **Baseline Verification (pre-edit)**:
  - `npm run typecheck`: PASS
  - `npm test`: `23` test files / `101` tests PASS
  - `npm run build`: PASS (`out/main/index.js`, `out/preload/index.js`, `out/renderer/`, `out/cli/index.js`)
  - `node out/cli/index.js doctor`: `pqcMlDsa65: true`, `pqcMlKem768: true`, `sqliteNative: true`, `airouterKeyConfigured: true`
  - `npm audit --omit=dev --audit-level=moderate`: `0 vulnerabilities`

## 2. Shared Contracts (`src/shared/`)

| File | Verified Exported Symbols |
| --- | --- |
| `src/shared/version.ts` | `KARO_VERSION` (`'0.1.5'`) |
| `src/shared/schemas.ts` | `AccessModeSchema`, `BrowserCapabilitySchema`, `ScreenshotEgressSchema`, `RiskClassSchema`, `BrowserActionClassSchema`, `ApprovalPromptSchema`, `ApprovalDecisionSchema`, `EffortLevelSchema`, `ScannerModeSchema`, `ScannerIdSchema`, `ScannerBinariesSchema`, `ScopeConfigSchema` (`version: z.literal(1)`), `AuditEntrySchema`, `HeaderCheckSchema`, `HeaderAuditReportSchema`, `VerificationStatusSchema` (`'open' | 'patched' | 'verified' | 'regression'`), `HttpPocExpectationSchema`, `PocSpecSchema` (`http_poc` \| `worktree_command`), `VerificationResultRecordSchema`, `FindingItemSchema`, `AgentStepTraceSchema`, `ChatMessageSchema`, `WorkspaceFileEntrySchema`, `JobItemSchema` |
| `src/shared/ipc.ts` | `KARO_MODELS` (default index `0`: `'deepseek/deepseek-v4-flash-0731'`), `BrowserBounds`, `AgentRunRequest`, `AgentRunResult`, `BrowserPolicyState`, `EvidenceExportResult`, `PqcAuditUiResult`, `OcrIngestUiResult`, `StorageStatus`, `PlaybookStats`, `EgressProxySummary`, `KaroDesktopApi` |

## 3. Core Domain (`src/core/`)

| Module | Verified File | Verified Key Symbols |
| --- | --- | --- |
| Runtime Coordinator | `src/core/karoRuntime.ts` | `KaroRuntime`, `loadOrCreateScope`, `saveScopeConfig`, `getKaroDir`, `getScopePath`, `getLedgerPath`, `getFindingsPath` |
| Scope & Containment | `src/core/scope/scopeEngine.ts` | `ScopeEngine`, `ScopeReasonCode`, `ScopedTarget`, `ScopeDecision`, `CommandEvaluation`, `normalizeIpOrHost`, `isCloudMetadataTarget`, `isPrivateOrLoopbackIp`, `matchesTargetRule`, `tokenizeCommand`, `checkDirectoryContainment` |
| Egress Proxy | `src/core/network/egressProxy.ts` | `ValidatingEgressProxy`, `EgressProxyOptions`, `EgressProxyStats` |
| Navigation & SSRF Guard | `src/core/browser/navigationGuard.ts` | `DnsLookupFn`, `validateSelector`, `validateNavigationHop`, `validateFrameOriginAccess`, `fetchWithRedirectGuard` |
| Browser Policy & Masking | `src/core/browser/headerAudit.ts`, `domMasker.ts`, `frameResolver.ts`, `maskTargets.ts`, `screenshotPolicy.ts` | `analyzeSecurityHeaders`, `DOM_MASK_COLLECT_SCRIPT`, `hasClosedShadowRoot`, `selectExecutionFrame`, `hideFieldsForCapture`, `EphemeralScreenshotStore`, `evaluateScreenshotEgress`, `MAX_SCREENSHOT_WIDTH`, `MAX_SCREENSHOT_BYTES` |
| Audit Ledger | `src/core/audit/auditLedger.ts` | `AuditLedger` (`append`, `verify`, `getPath`) |
| Sanitization & LLM01 | `src/core/security/sanitizer.ts` | `redactSecrets`, `redactUrl`, `wrapUntrustedPayload` |
| Approval Gate | `src/core/policy/approvalGate.ts` | `ApprovalGate`, `MAX_GRANT_TTL_MS`, `DEFAULT_APPROVAL_TIMEOUT_MS` |
| Worktrees | `src/core/git/worktreeManager.ts` | `WorktreeManager`, `WorktreeInfo` |
| Patch Verification | `src/core/verify/verifyRunner.ts` | `executeFindingVerification`, `VerifyFindingInput`, `VerifyFindingOutcome`, `VerifyRunnerDeps` |
| Findings Persistence | `src/core/agent/findingsStore.ts`, `findingsSqliteStore.ts` | `loadFindings`, `saveFindingsAtomic`, `withFindingVerifyLock`, `isFindingVerifyInFlight`, `getSqlitePath`, `loadFindingsSqlite`, `saveFindingsSqlite`, `getStorageStatus` |
| Agent Loop & Tools | `src/core/agent/agentLoop.ts`, `toolRegistry.ts` | `runAgentLoop`, `KARO_TOOLS`, `KARO_INTERACTIVE_BROWSER_TOOLS`, `KARO_SCANNER_TOOLS`, `getActiveKaroTools`, `executeScopedTool` |
| Playbooks | `src/core/playbooks/playbookStore.ts` | `promoteVerifiedPlaybook`, `appendRegressionTrace`, `searchPlaybooks`, `formatPlaybooksForAgent`, `getPlaybookStats` |
| Scoped Scanners | `src/core/scanners/scannerPresets.ts`, `scannerRunner.ts`, `pqcAuditor.ts` | `SCANNER_IDS`, `REPO_SCANNER_IDS`, `SCANNER_LIMITS`, `FFUF_LIMITS`, `NMAP_LIMITS`, `NUCLEI_SEVERITIES`, `resolveScannerBinary`, `buildScannerEnv`, `runScannerProcess`, `probeScannerVersion`, `auditRepoPqc`, `auditTlsPqc` |
| OCR Ingestion | `src/core/ocr/documentOcr.ts` | `extractLocalDocumentText`, `buildUnlimitedOcrPayload`, `parseOcrReportCandidates`, `ingestDocumentWithOcr` |
| Evidence & PQC | `src/core/evidence/evidenceBundle.ts`, `pqcSigning.ts`, `reproCompliance.ts` | `createEvidenceBundle`, `verifyEvidenceBundle`, `loadOrCreateSigningKey`, `isMlDsa65Supported`, `deriveSpkiFields`, `loadOrCreatePqcSigningKey`, `signManifestPqc`, `verifyManifestPqc`, `buildFindingReproScripts`, `mapFindingCompliance`, `dedupeFindingsByRootCause`, `buildCoverageGapReport` |
| AI Router Client | `src/core/ai/routerClient.ts` | `RouterClient`, `LlmChatFn`, `AgentTurnRequest`, `AgentTurnResponse` |
| Diagnostics & Demo | `src/core/demo/showcaseDemo.ts` | `runDoctorCheck`, `buildSampleVaptPdf`, `scaffoldShowcaseWorkspace` |

## 4. CLI & Desktop Entrypoints

- **CLI (`src/cli/index.ts`)**: Manual `process.argv.slice(2)` parser (`getFlag`, `getFlagValues`, `getIntFlag`). Currently supports `init`, `scope`, `headers`, `ledger verify`, `findings`, `scan`, `evidence`, `doctor`, `demo`, `audit pqc`, `ocr ingest`, `worktree`, `run`, `verify`. Exit codes are currently ad-hoc (`0`, `1`, `2`).
- **Desktop Main (`src/main/index.ts`, `src/main/keyVault.ts`)**: Electron `BrowserWindow` + `WebContentsView` (`partition: 'karo-target'`), `KeyVault` (`safeStorage` DPAPI `vault.enc.json` + `vault.secrets.enc.json`), strict IPC sender verification (`isTrustedMainWindowUrl`), frozen-page CDP screenshot masking.
  - **Discovered IPC Bug**: `src/main/index.ts:821` sends `'karo:findings'` after `karo:verify-finding`, whereas `src/preload/index.ts:53` and `src/main/index.ts:872,921,1030` use `'karo:findings-changed'`.
- **Renderer (`src/renderer/src/App.tsx`, `src/renderer/src/styles/index.css`)**: 3-pane Obsidian UI (`#08080A` / `#0F0F12`), tabs `browser | terminal | findings | diff | jobs`. Currently uses `focus:outline-none` without `focus-visible` rings, lacks high-contrast/reduced-motion CSS preferences, and lacks full ARIA modal/live-region wiring.

## 5. Missing Capabilities Required for v0.2.0

1. `src/errors/codes.ts` typed error taxonomy (`config`, `scope`, `network`, `target`, `tool`, `internal`, `cancelled`), strict 3-part error contract, exit codes `0`–`5`.
2. `AbortSignal` propagation across all engines + `karo resume <runId>` checkpointing.
3. §5 CLI usability (`karo scan .`, `karo init` interactive <=6 questions, `karo explain <id>`, `karo wizard`, progressive `--help` + `--advanced`, `--sarif`/`--porcelain`/`--quiet`/`--no-color`, shell completions, man page, `--version` + build hash, localization catalog, pre-egress banner, UI accessibility + IPC fix).
4. §6 longevity & OSS governance (`schemaVersion` + `karo migrate`, plugin boundary + conformance kit, `dependency-cruiser`, readability enforcement, StrykerJS >=80% on new decision code, Apache-2.0 rebranding replacing `"Open-Core"`, root `LICENSE`, `CHANGELOG.md`, `CONTRIBUTING.md`, `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `.github/` templates, `docs/maintainers.md`, `GLOSSARY.md`, `examples/`).
5. §7 Assertion Engine (`Assertion` contract + `partial` / `inconclusive` / `asserting` states + `repeats=5` + expected-failure matcher).
6. §8 `karo fix-bypass`, §9 `karo cache-probe`, §10 `karo secrets validate` (15+ providers, offline unit mocks), §11 `karo scan --changed`, §12 `karo/regression/<slug>.test.<ext>` generator, §13 SARIF 2.1.0 + `karo gate`.
