# Good First Issues (10 Seeded Starter Tasks)

Each issue below is self-contained, testable with `vitest`, and aligned with `ARCHITECTURE.md` layer boundaries.

1. **Add Ruby Bundler (`Gemfile.lock`) ecosystem detection to `detectRepositoryTestStack`**
   - File: `src/core/regression/regressionGenerator.ts` + `test/regressionGenerator.test.ts`
   - Acceptance: Detect RSpec when `Gemfile` exists and keep fallback clean without external calls.

2. **Add `karo rules list` CLI helper surfacing SARIF rule IDs & `helpUri` links**
   - File: `src/core/interop/sarifInterop.ts`, `src/cli/index.ts`, `test/sarifAndGate.test.ts`
   - Acceptance: `--json` & `--porcelain` outputs tested.

3. **Surface `checkRunCheckpoint` stale age warnings inside `karo status`**
   - File: `src/cli/ux.ts`, `test/cliUxContracts.test.ts`
   - Acceptance: Warn cleanly when any paused checkpoint is > 24h old (using injectable clock).

4. **Add `.env.production` / `.npmrc` parser hints to `collectRepoSourcesForSecretScan`**
   - File: `src/cli/ux.ts`, `test/secretValidator.test.ts`
   - Acceptance: Detect exposed `_authToken=` in fixture `.npmrc` offline without touching `$HOME`.

5. **Add Go (`*_test.go` + `go.mod`) import resolution to `changedScanner.ts`**
   - File: `src/core/impact/changedScanner.ts`, `test/changedScanner.test.ts`
   - Acceptance: Map changed `.go` package files to `_test.go` targets cleanly.

6. **Implement an example custom `ScannerPlugin` passing `runPluginConformanceSuite`**
   - File: `examples/`, `test/pluginConformance.test.ts`
   - Acceptance: Zero core edits; conformance kit verifies scope, abort, and redaction.

7. **Add localized Spanish (`es`) message bundle entries using `MESSAGE_CATALOG` keys**
   - File: `src/core/i18n/catalog.ts`, `test/cliUxContracts.test.ts`
   - Acceptance: All `Intl.PluralRules('es')` forms exercised with zero string concatenation.

8. **Expose `cache-probe` TTL histogram summary inside `report.md` Markdown bundle section**
   - File: `src/core/evidence/evidenceBundle.ts`, `test/sarifAndGate.test.ts`
   - Acceptance: Script-free HTML escaping verified + existing bundle tests green.

9. **Add keyboard shortcut cheat-sheet dialog (`?` key) to Desktop UI**
   - File: `src/renderer/src/App.tsx`, `test/uiA11yAndIpc.test.ts`
   - Acceptance: `Escape` closes modal, restores focus cleanly, passes high-contrast theme.

10. **Add per-provider secret rotation documentation links into `SUPPORTED_SECRET_PROVIDERS`**
    - File: `src/core/secrets/providers.ts`, `test/secretValidator.test.ts`
    - Acceptance: Every provider includes a canonical HTTPS vendor revocation URL cleanly.
