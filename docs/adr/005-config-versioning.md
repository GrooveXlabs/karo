# ADR-005: Config Versioning, `schemaVersion` Migration & Deprecation Policy (`§4`, `§6`)

- **Status**: Proposed (Phase 0)
- **Context**: `v0.1.5` persists `.karo/karo.scope.json` with `version: 1` (`src/shared/schemas.ts:73`) and SQLite `store_meta.schema_version = '1'` (`src/core/agent/findingsSqliteStore.ts:82`). v0.2.0 introduces `schemaVersion`, budget/log/plugin settings, and a 2-year maintainer longevity commitment.
- **Decision**:
  1. **Versioned Config Schema (`Zod`)**:
     - Introduce `CURRENT_SCHEMA_VERSION = 2`.
     - Support reading legacy v1 configs (`version: 1`, no `schemaVersion`) cleanly with deterministic defaults in memory, emitting a structured deprecation warning pointing to `karo migrate`.
     - v2 config adds `schemaVersion: 2` (retaining `version: 1` or optional `version` alias during the 2-minor transition window so v0.1.5 readers/tools are documented).
  2. **`karo migrate` with Atomic Backup**:
     - Before mutating `.karo/karo.scope.json` or `.karo/karo.sqlite`, create an atomic timestamped backup under `.karo/backups/<timestamp>/`.
     - Validate source via v1 Zod schema -> transform -> validate via v2 Zod schema -> atomic write (`tmp` + `rename` with Windows `EPERM` retry) -> record `config.migrate` in `AuditLedger`.
     - Idempotent: running `karo migrate` on an already-v2 workspace is a safe no-op returning exit code `0`.
  3. **Semver & 2-Minor Deprecation Policy**:
     - Breaking CLI flag, JSON output schema, or config field changes require a `2`-minor-version deprecation window with machine-readable `deprecated` warnings before removal in the next major version.
- **Consequences**: Existing v0.1.5 workspaces upgrade safely with zero silent corruption and instant rollback via `.karo/backups/`.
