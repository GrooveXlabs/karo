# ADR-003: Regression Test Regeneration vs. Human Edits (`§12`)

- **Status**: Proposed (Phase 0)
- **Context**: `§12` generates permanent repository regression tests under `karo/regression/<slug>.test.<ext>` so verified security fixes stay fixed in CI. Regenerating tests later must never silently destroy hand-authored assertions or custom setups written by engineers.
- **Decision**:
  1. **Explicit Ownership Header Marker**: Every generated test file starts with a machine-readable header comment:
     - `// karo:generated v1 finding=<id> sha256=<hash>`
     - Optional human-override marker: `// karo:human-edited` (or hash mismatch between file body and recorded `sha256` header).
  2. **Safe Regeneration Policy**:
     - If the target file does not exist -> write `karo/regression/<slug>.test.<ext>` with `karo:generated` marker and content hash.
     - If the file exists AND its body matches the recorded `karo:generated` hash -> safe idempotent update in place.
     - If the file has been modified by a human (missing marker, `karo:human-edited`, or hash mismatch) -> **never overwrite** the human file. Instead, mark the old file header or write the new version alongside as `karo/regression/<slug>.v<n>.test.<ext>` with `// karo:superseded` reference (or emit a typed warning and record `karo:superseded` metadata).
  3. **Credential Safety**: Authenticated regression tests reference `process.env[secretRefEnvName]` / `secretRef` lookup helpers and NEVER embed raw secrets or tokens in generated source files.
  4. **Fail-on-Revert / Pass-on-Patch Contract**: Generated tests run in `<= 10s`, fail deterministically when the security patch is reverted, and pass when patched.
- **Consequences**: Teams can safely customize generated regression tests without fear of `karo` clobbering manual test logic.
