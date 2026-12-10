# Karo

> **Apache-2.0 Autonomous AppSec, Scope-Locked Verification & Tamper-Evident Evidence Studio (`CLI + Electron Desktop`)**

Karo helps security engineers and application teams move from raw scan output to **deterministically verified fixes**, bypass sweeps, validated exposed secrets, CI/CD policy gates, and **Ed25519 + NIST FIPS 204 ML-DSA-65** signed evidence bundles.

---

## Screenshots (`v0.2.0`)

| Scoped Browser & Agent Audit | PQC Auditor & `ML-DSA-65` Evidence | Isolated Worktree Proof & Diff |
|---|---|---|
| ![Scoped Browser & Agent Audit](docs/media/01-studio-scoped-browser.png) | ![PQC Auditor & Signed Evidence](docs/media/02-findings-and-pqc-evidence.png) | ![Worktree Proof & Diff](docs/media/03-worktree-diff-and-verify.png) |

| Scope-Enforced Terminal | Engagement Scope Policy | Encrypted KeyVault & SecretRefs |
|---|---|---|
| ![Scoped Terminal](docs/media/04-terminal-execution.png) | ![Scope Policy Modal](docs/media/05-engagement-scope-policy.png) | ![KeyVault & SecretRefs](docs/media/06-keyvault-secretrefs.png) |

---

## 5-Minute Quickstart (Zero-Config First Run)

**Prerequisite:** Node.js `>= 24.0.0` (`.nvmrc` pinned; uses built-in `node:sqlite` + OpenSSL 3.5 `ML-DSA-65`).

```bash
npm ci
npm run build:cli

# 1. Zero-config repository scan (no config file required, zero network egress)
node out/cli/index.js scan .

# 2. Check runtime capabilities, PQC crypto, SQLite WAL, and loopback proxy
node out/cli/index.js doctor

# 3. Configure an explicit authorized target scope (interactive <=5 prompts, or pass flags)
node out/cli/index.js init --target https://127.0.0.1 --allow-private --yes

# 4. Inspect why any finding fired and how to reproduce it cleanly
node out/cli/index.js explain <finding-id>

# 5. Enforce deterministic CI/CD policy gate (exit codes 0-5)
node out/cli/index.js gate --fail-on CRIT,HIGH --require-verified
```

Prefer guided interactive onboarding? Run `karo wizard --journey scan`.

---

## Core v0.2.0 Capabilities

- **Multi-Assertion Verification (`src/core/verify/assertionEngine.ts`):** Deterministically executes `exploit_fails` (5x repeats), `negative_control`, `revert_confirm` (via detached `HEAD` git worktrees), `targeted_suite`, and `coverage_delta`, rejecting crash-on-both-sides `500`s and route-deletion empty `404`s.
- **Ordered Bypass Sweeps (`karo fix-bypass`):** Executes 10 ordered HTTP/auth/path/header/GraphQL transform classes (`version_swap` through `bulk_sibling`) with raw target path preservation, content-hash IDs, redirect host re-scoping, and `verified -> partial` downgrade when a bypass survives.
- **Bounded Cache Deception & Poisoning (`karo cache-probe`):** Conservative detection distinguishing `deception_confirmed`, `poison_confirmed` (`Request 1` with ephemeral canary + `Request 2` without unkeyed header), and reflection-only (`reflection_unverifiable`), capped at `3` probe sequences per path.
- **Deduplicated Secret Validation (`karo secrets validate`):** Covers `16` secret providers (`Stripe`, `GitHub`, `GitLab`, `Slack`, `SendGrid`, `GCP`, `Azure SAS`, `OpenAI`, `Anthropic`, `npm`, `PyPI`, `Docker Hub`, `AWS`, `Twilio`, `PostgreSQL`, `Redis`) hashed via SHA-256 (`last4` + `valueHash` only), safely offline by default and gated behind allowlisted API hosts with `--online --confirm`.
- **Changed-File Impact Scanning (`karo scan . --changed <ref>`):** Walks `git diff --name-status -M` reverse importers (capped cleanly at `50`), maps affected HTTP endpoints and targeted tests, and reports strict `coverage_gap` cleanly.
- **Permanent Regression Tests (`karo regression generate`):** Emits hermetic `vitest` / `jest` / `node:test` suites under `karo/regression/` using `karo:generated` ownership hashes, secret env refs (`secretRefEnvVar`), human-edit protection, and `karo:superseded` preservation.
- **SARIF 2.1.0 & CI Policy Gate (`karo sarif`, `karo gate`):** Schema-validated two-way SARIF interop and centralized exit codes (`0` clean, `1` over threshold, `2` operational/config/network error, `3` verification regression, `4` scope violation, `5` cancelled/kill switch).
- **Tamper-Evident Hybrid PQC Evidence (`karo-evidence/2`):** SHA-256 manifest + hash-chained ledger covering findings, worktree diffs, scans, bypass, cache, secret, and impact artifacts, signed with Ed25519 + NIST `ML-DSA-65`.

---

## Security & Scope Boundaries

- **Deny by default:** `ScopeEngine` blocks private/loopback SSRF ranges unless explicitly configured and prioritizes `deniedTargets` over `allowedTargets`.
- **Connect-time DNS pinning:** `ValidatingEgressProxy` and `validateNavigationHop` pin resolved IPs at socket connect without installing an intercepting MITM CA.
- **No LLM self-attestation:** Models author payloads; deterministic matchers decide verification state (`open -> patched -> verified | partial | regression | inconclusive`).

---

## Documentation & Licensing

- **License:** [Apache-2.0](LICENSE) — 100% Open Source (`GrooveXlabs/karo`).
- **Getting Started Glossary:** [GLOSSARY.md](GLOSSARY.md)
- **Interactive 10-Scenario Gallery & CI Template:** [examples/README.md](examples/README.md)
- **Contributing & Good First Issues:** [CONTRIBUTING.md](CONTRIBUTING.md) · [docs/good-first-issues.md](docs/good-first-issues.md)
- **Architecture & Maintainer Release Guide:** [ARCHITECTURE.md](ARCHITECTURE.md) · [docs/maintainers.md](docs/maintainers.md)
- **Security Policy & Disclosure SLA:** [SECURITY.md](SECURITY.md)
