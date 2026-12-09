# Karo v0.2.0 Examples Gallery (10 Real-World Scenarios)

Each scenario shows the **Before** (vulnerable / brittle check), the exact copy-pasteable **Karo command**, and the **After** (verified outcome / CI gate behavior).

## 1. Zero-Config First Scan on an Unknown Repo
- **Before:** Engineers skip AppSec tooling when setup requires 50 lines of YAML.
- **Run:** `karo scan .`
- **After:** Discovers leaked test keys + weak crypto deterministically in SQLite without any config file or outbound network calls, ending with `Next: karo explain <finding-id>`.

## 2. Explaining Why a Finding Fired (`karo explain`)
- **Before:** Raw scanner JSON gives cryptic line numbers with no clear reproduction.
- **Run:** `karo explain <finding-id>`
- **After:** Prints (1) why it fired, (2) matcher/assertion evidence, (3) redacted HTTP/command transcript, (4) copy-pasteable manual repro, and (5) fix + regression workflow.

## 3. Verifying an IDOR Patch with Multi-Assertions (§7)
- **Before:** A dev returns HTTP `403` on one URL or crashes with `500`, assuming the fix works.
- **Run:** `karo verify f-idor-102 --mode replay --confirm`
- **After:** Executes `exploit_fails` (5 repeats), `negative_control` (authorized owner still works), and `revert_confirm` (fails unpatched baseline). Rejects accidental `500`s and route-deletion `404`s as `inconclusive`.

## 4. Catching Trailing-Slash & Proxy Header Bypasses (`karo fix-bypass`)
- **Before:** `/admin/users` is blocked, but `/admin/users/`, `//admin/users`, or `X-Forwarded-For: 127.0.0.1` bypasses auth.
- **Run:** `karo fix-bypass f-admin --confirm`
- **After:** Runs all 10 deterministic transform classes, detects the surviving bypass, and automatically transitions `verified` -> `partial` (gate exit `3`).

## 5. GraphQL GET vs POST Auth Bypass Detection
- **Before:** `POST /graphql` enforces Bearer JWT, while `GET /graphql?query={users{id}}` bypasses middleware.
- **Run:** `karo fix-bypass f-gql --confirm`
- **After:** `graphql_transform` converts `POST` to unauthenticated `GET`, identifies `survives`, and blocks release gate.

## 6. Web Cache Deception & Poisoning Triage (`karo cache-probe`)
- **Before:** `/api/profile/avatar.css` serves Alice's cached JSON payload publicly to Bob; `/api/landing` caches `X-Forwarded-Host` into HTML.
- **Run:** `karo cache-probe --url http://127.0.0.1:4000/api/landing --confirm`
- **After:** Uses ephemeral `karocn-*` + `_kcb=` cache-busters (`<= 3` probes/path), distinguishes `poison_confirmed` from benign `reflection_unverifiable`, and provides header/purge guidance.

## 7. Deduplicated Secret Triage Without Disk Leaks (`karo secrets validate`)
- **Before:** Three files leak the same key; raw secrets end up in CI logs and tickets.
- **Run:** `karo secrets validate --json`
- **After:** Deduplicates by SHA-256 across 16 provider detectors, prints only `last4` + `valueHash` + blast radius, and keeps remote validation safely offline unless `--online --confirm` is passed.

## 8. PR Changed-File Impact Analysis (`karo scan . --changed`)
- **Before:** Every tiny CSS tweak triggers a slow full-suite run, or a touched auth helper goes untested.
- **Run:** `karo scan . --changed origin/main --strict`
- **After:** Parses `git diff --name-status -M`, walks reverse importers (capped at 50), extracts affected HTTP endpoints, maps targeted tests, and exits `1` on uncovered source files.

## 9. Emitting Hermetic CI Regression Tests (`karo regression generate`)
- **Before:** Fixed vulnerabilities silently regress three months later; re-running generators clobbers engineer edits.
- **Run:** `karo regression generate f-idor-102 --secret-ref-env KARO_TEST_TOKEN`
- **After:** Emits `karo/regression/<slug>.test.ts` with `// karo:generated v1 ...`, injects auth from env vars (zero hardcoded secrets), refuses overwriting human-edited bodies without `--force`, and preserves older versions with `// karo:superseded`.

## 10. Drop-In GitHub Actions CI Security Gate + PQC Bundle Export
- **Before:** Teams struggle to enforce deterministic verification + SARIF uploads in GitHub Actions.
- **Template:** See [`ci-template/.github/workflows/karo-security-gate.yml`](ci-template/.github/workflows/karo-security-gate.yml) — runs `karo scan .`, `karo gate --fail-on CRIT,HIGH`, SARIF output, and hybrid PQC evidence export on every PR.
