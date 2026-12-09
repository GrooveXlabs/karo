# Karo Glossary

Beginner-friendly definitions of core AppSec and verification terms used across Karo's CLI, configuration, and evidence bundles.

- **Scope (`karo.scope.json`)**: The explicit allowlist (`allowedTargets`), denylist (`deniedTargets`), and network boundary enforced by `ScopeEngine` before any socket connects. Deny rules always win over allow rules.
- **Finding**: A recorded security issue stored transactionally in `.karo/karo.sqlite` with severity (`CRIT`, `HIGH`, `MED`, `LOW`, `INFO`), target, reproducible `pocCommand`, and verification lifecycle state.
- **Assertion**: A deterministic pass/fail check executed by `src/core/verify/assertionEngine.ts` (for example `exploit_fails`, `negative_control`, `revert_confirm`, `targeted_suite`, `coverage_delta`).
- **Matcher**: An objective predicate (`status`, `bodyIncludes`, `bodyExcludes`, `headerName`, `exitCode`, `coverageDeltaMin`) evaluated by code—never an LLM opinion—to decide whether an assertion or bypass variant passed or failed.
- **Verdict (`verificationStatus`)**: Deterministic lifecycle state of a finding: `open` -> `patched` -> `verified` | `partial` | `regression` | `inconclusive`.
- **Bypass Variant (`fix-bypass`)**: A deterministic request mutation (for example `version_swap`, `trailing_slash`, `path_encoding`, `safe_method_swap`, `graphql_transform`) tested against a patched endpoint to ensure the fix cannot be bypassed.
- **Worktree (`karo/fix-*`)**: An isolated Git working directory under `.karo/worktrees/` managed by `WorktreeManager` so candidate fixes never mutate your checked-out `main` branch until reviewed.
- **Audit Ledger (`.karo/audit.jsonl`)**: An append-only, SHA-256 hash-chained log of every scope allow/block, scan, verification, bypass sweep, and config migration with automatic secret redaction.
- **Evidence Bundle (`karo-evidence/2`)**: A sealed, tamper-evident directory under `.karo/evidence/` signed with both Ed25519 and NIST FIPS 204 ML-DSA-65 covering findings, ledger, repro scripts, and verified run artifacts.
- **SecretRef**: An opaque named reference (e.g. `env` var name or OS SafeStorage vault key) resolved at execution time so raw credentials never appear in disk artifacts, logs, or generated regression tests.
- **Canary (`cache-probe`)**: A benign, non-executing token (`karocn-*`) injected with a unique `_kcb=` cache-buster to test shared-cache poisoning cleanly without affecting live user traffic.
- **Gate (`karo gate`)**: A deterministic CI check mapping workspace findings, verification regressions, bypass survival, exposed live secrets, and strict coverage gaps onto exit codes `0`–`5`.
