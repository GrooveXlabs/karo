# Contributing to Karo

Thank you for helping improve Karo (`Apache-2.0`).

## Your First Change (10-Minute Walkthrough)

1. **Install Node 24 LTS** (matching `.nvmrc`) and dependencies:
   ```bash
   npm ci
   ```
2. **Run all verification gates cleanly before making edits**:
   ```bash
   npm run typecheck
   npm run lint:boundaries
   npm run lint:readability
   npm run build:schemas
   npm test
   ```
3. **Explore the modular layers** (enforced strictly by `.dependency-cruiser.cjs`):
   - `src/errors/` & `src/shared/` — Isolated error taxonomy, exit codes (`0`–`5`), IPC channels, and Zod schemas. Zero imports from `core`, `cli`, or `electron`.
   - `src/core/` — Pure verification engines (`scope`, `verify`, `bypass`, `cache`, `secrets`, `impact`, `regression`, `interop`, `audit`, `evidence`, `plugins`, `i18n`, `execution`, `config`). Must never import `electron` or `cli`.
   - `src/cli/` — Operator CLI & UX formatters (`src/cli/index.ts`, `src/cli/ux.ts`). Must never import `electron`.
   - `src/main/`, `src/preload/`, `src/renderer/` — Electron Desktop workbench isolated via typed preload bridge.
4. **Pick a starter task**: See [docs/good-first-issues.md](docs/good-first-issues.md) for 10 well-scoped starter issues with exact file paths and acceptance tests.
5. **Before opening a PR**:
   - Ensure `npm run typecheck`, `npm run lint:boundaries`, `npm run lint:readability`, `npm run build:schemas`, `npm test`, and `npm run build` all pass with zero warnings.
   - If you changed core decision logic (`src/core/verify/`, `src/core/bypass/`, `src/core/secrets/`, `src/core/impact/`, `src/core/interop/`, `src/core/cache/`, `src/core/regression/`), run `npm run test:mutation` (minimum `80%` Stryker score).
   - Never add external network calls in Vitest unit tests; use `test/fixtures/vuln-app/` on `127.0.0.1` or injected mock transports.
