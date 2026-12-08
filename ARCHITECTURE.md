# Karo Architecture (`v0.2.0`)

Karo is an Apache-2.0 Open Source AppSec, Scope-Locked Browser & Deterministic Patch Verification Studio (`CLI + Electron Desktop`).

## 1. Layered Module Map

```
src/
  errors/            # §4 Typed error classes (codes.ts), 3-part error contract, exit codes 0-5
  shared/            # Zod versioned contracts (schemas.ts), IPC types (ipc.ts), KARO_VERSION + build hash
  core/              # Framework-free & Electron-free domain security + verification engines
    scope/           # ScopeEngine (33-rule authority/IDN/IPv6/CIDR/path containment + command gate)
    network/         # ValidatingEgressProxy (connect-time HTTP/CONNECT proxy + IP pinning)
    browser/         # navigationGuard, headerAudit, domMasker, frameResolver, maskTargets, screenshotPolicy
    audit/           # Append-only SHA-256 hash-chained AuditLedger
    security/        # Secret redaction (redactSecrets, redactUrl) & OWASP LLM01 delimiters
    policy/          # In-memory ApprovalGate (bounded TTL/uses, no wildcards)
    git/             # Isolated WorktreeManager (karo/fix-<slug>, shell: false)
    verify/          # §7 Assertion Engine (exploit_fails, negative_control, revert_confirm, repeats=5)
    bypass/          # §8 Deterministic fix-bypass transform engine (sha256 variant IDs, 120s cap)
    cache/           # §9 Cache deception & poisoning prober (canary isolation, cap 3/path)
    secrets/         # §10 15+ provider secret validator (secretRef isolation, hash+last4 ledger)
    impact/          # §11 git diff --name-status -M -> importer graph (cap 50) -> endpoints -> tests
    regression/      # §12 Safe regression test generator (karo:generated / karo:superseded)
    interop/         # §13 Two-way SARIF 2.1.0 mapper & karo gate evaluator
    plugins/         # §6 Plugin interfaces (scanner/OCR/validator) & conformance kit
    config/          # §4/§6 Zod schemaVersion config loader, karo migrate + atomic backup
    scanners/        # Fixed-argv scanner presets, sandboxed scannerRunner, PQC auditor
    ocr/             # Local/loopback/opt-in-cloud document OCR ingestion
    evidence/        # karo-evidence/2 hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 bundles, repro/, coverage.json
    agent/           # Bounded LLM loop, scoped toolRegistry, SQLite WAL + atomic findingsStore
    playbooks/       # Fail-closed verified fix memory (promoted strictly on deterministic replay)
    ai/              # RouterClient (allowlisted HTTPS / loopback Ollama, redirect: 'error')
    demo/            # Single-probe doctor diagnostics & offline demo scaffolding
  cli/               # Headless CLI binary (out/cli/index.js) + progressive help, wizard, explain, completions
  main/              # Electron main process, DPAPI KeyVault, WebContentsView scope lock
  preload/           # Minimal contextBridge (window.karoApi)
  renderer/          # Accessible Obsidian React UI (#08080A, 1px neutral borders, keyboard/ARIA/high-contrast)
```

## 2. Data Flow Diagram

```mermaid
flowchart TD
  Op[Operator / CI: CLI or Desktop UI] --> Gate{ScopeEngine + ApprovalGate + Budgets}
  Gate -->|Denied / Out of Scope| Ledger[(AuditLedger: SHA-256 JSONL)]
  Gate -->|AbortSignal / Kill Switch| Exit5[Exit Code 5 + Resume Checkpoint]
  Gate -->|Allowed| Net[ValidatingEgressProxy / navigationGuard IP-Pinned]
  Gate -->|Repo / Worktree| WT[WorktreeManager: karo/fix-slug]

  Net --> Engines[Verification Engines: Assert / Fix-Bypass / Cache-Probe / Secrets / Scanners]
  WT --> Engines

  Engines -->|Redacted Outcomes| Store[(SQLite WAL + findings.json)]
  Engines --> Ledger
  Store --> Out[Evidence Bundle v2 Ed25519+ML-DSA-65 / SARIF 2.1.0 / Regression Tests / Gate 0-5]
  Ledger --> Out
```

## 3. Global Invariants (§3)

1. **Content-Hash Determinism**: Variant IDs (`bypass/<id>.json`), finding IDs, and artifact hashes derive from canonical SHA-256 inputs; reruns are idempotent.
2. **Matcher or Nothing**: Every assertion and PoC requires an explicit deterministic matcher (`status`, `bodyIncludes`, `bodyExcludes`, `headerName`, `exitCode`).
3. **No LLM Adjudication**: LLMs may propose patches or summarize `<untrusted_target_response>` data, but NEVER set `verified`, `live`, `poison_confirmed`, or `survives`.
4. **Scope Before Socket**: `ScopeEngine.isTargetAllowed` and/or `validateNavigationHop` execute before any outbound socket or child scanner launch.
5. **Central Budgets**: Every long-running engine honors `AbortSignal` and §15 caps (30s assertion, 120s/40-variant bypass sweep, 3 probes/path cache check, 5s concurrency-2 secret probe, 10s generated test, 5m `verify --all`).
6. **Ledger Before Bundle**: Every allow/block/verification decision appends to `AuditLedger` (fail-closed) before evidence bundle export/signing.
7. **Redaction by Default**: Secrets, tokens, and URL credentials are scrubbed before logs, traces, reports, SARIF, and regression tests; §10 persists `sha256` + `last4` + `provider` only.
8. **Cross-Platform or Typed Capability Error**: Windows (`win32`) and POSIX differences are handled via `shell: false`, `taskkill.exe` / `-pid`, and typed capability errors rather than silent skips.
9. **Zero Network in Unit Tests**: All unit tests run offline via dependency-injected mocks or ephemeral `127.0.0.1` loopback fixtures.
10. **Idempotent Reruns**: Re-running `init`, `migrate`, `fix-bypass`, `regression` generation, and `verify` converges cleanly without corrupting state or human edits.

## 4. Ten Years From Now

If a maintainer opens `D:\Bhaaratxa\karo` ten years from today:
- **Crypto-Agility Without Rewrite**: Every signed bundle (`karo-evidence/2`) and config envelope carries explicit algorithm and schema identifiers (`ed25519` + `ml-dsa-65`, `schemaVersion`), allowing new NIST/post-quantum algorithms or hash suites (`v3`) to sit alongside `v1`/`v2` verifiers without invalidating historical audits.
- **Zero Lock-In Formats**: Findings live in standard SQLite + JSON (`findings.json`), audit logs in plain SHA-256 JSONL (`audit.jsonl`), reports in script-free HTML/Markdown and OASIS SARIF 2.1.0, and regression tests in standard standalone `.test.ts`/`.test.js` files.
- **Enforced Layer Boundaries**: `dependency-cruiser` prevents Electron or UI state from leaking into `src/core/`, ensuring the security core remains runnable in headless Node/containers long after Electron major versions rotate.
- **Safe Evolution**: `karo migrate` with atomic backups and the 2-minor deprecation policy protect operator workspaces across upgrades, while pure Apache-2.0 licensing keeps every engine auditable and forkable.
