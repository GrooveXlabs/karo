# ADR-004: Plugin Boundary, Layer Isolation & Conformance Kit (`§6`)

- **Status**: Proposed (Phase 0)
- **Context**: Karo v0.1.5 already separates `src/shared/`, `src/core/`, `src/cli/`, and `src/main/`/`src/preload/`/`src/renderer/` (`ARCHITECTURE_MAP.md`). v0.2.0 adds new engines (§7–§13) and §6 longevity guarantees requiring strict module boundaries and extensible adapter contracts.
- **Decision**:
  1. **Strict Acyclic Layering (enforced by `dependency-cruiser`)**:
     - `src/errors/` & `src/shared/` -> zero dependencies on `core`, `cli`, `main`, `renderer`, or `electron`.
     - `src/core/` -> may import `src/shared/`, `src/errors/`, and Node built-ins; MUST NEVER import `electron`, `src/main/`, `src/preload/`, `src/renderer/`, or `src/cli/`.
     - `src/cli/` -> may import `src/core/`, `src/shared/`, `src/errors/`; MUST NEVER import `electron` or `src/main/`/`src/renderer/`.
     - `src/main/` & `src/preload/` -> Electron boundary; `src/renderer/` may import `src/shared/` types only (never `src/core/` or Node built-ins).
  2. **Explicit Plugin Interface (`src/core/plugins/`)**:
     - Narrow, typed contracts for `ScannerPlugin`, `OcrProviderPlugin`, and `SecretValidatorPlugin` with mandatory `id`, `schemaVersion`, `validateTarget(engine)` hook, and `execute(ctx, abortSignal)`.
     - Every plugin MUST pass `ScopeEngine` before network/filesystem side effects, return redacted outputs, and honor `AbortSignal`.
  3. **Conformance Test Kit**: Ship a reusable `runPluginConformanceSuite(plugin)` test helper verifying scope enforcement, redaction, `AbortSignal` cancellation, and zero-network mock behavior.
- **Consequences**: Prevents Electron leakage into CLI/core, enables third-party/community adapters in Apache-2.0 OSS, and guarantees architectural boundaries via CI `dependency-cruiser`.
