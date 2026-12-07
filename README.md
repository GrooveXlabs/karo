# Karo

> Open-Core Autonomous AppSec, Scope-Locked Browser & Patch Verification Studio (`CLI + Electron Desktop`).

Karo combines authorized reconnaissance, live embedded target inspection, isolated `git worktree` patching, and tamper-evident hash-chained audit logging under zero token markup (`AIRouter.in`, BYOK, or local `Ollama`).

## Quick Start

```powershell
# Run CLI commands directly
npm run cli -- init --target https://staging.example.com
npm run cli -- scope show
npm run cli -- headers https://staging.example.com
npm run cli -- ledger verify

# Configure absolute scanner paths, then run an approved preset
npm run cli -- scope scanners --mode presets --httpx C:\tools\httpx.exe --nuclei C:\tools\nuclei.exe --ffuf C:\tools\ffuf.exe --nmap C:\tools\nmap.exe --semgrep C:\tools\semgrep.exe --gitleaks C:\tools\gitleaks.exe --osv C:\tools\osv-scanner.exe --templates C:\tools\nuclei-templates --wordlists C:\tools\wordlists --semgrep-rules C:\tools\semgrep-rules
npm run cli -- scan httpx https://staging.example.com --confirm
npm run cli -- scan ffuf https://staging.example.com/FUZZ --wordlist common.txt --rate 10 --confirm
npm run cli -- scan nmap staging.example.com --ports 80,443,8080 --confirm
npm run cli -- scan semgrep src/ --confirm
npm run cli -- scan gitleaks src/ --confirm
npm run cli -- scan osv package-lock.json --confirm

# Deterministically verify a recorded finding (baseline failure -> worktree fix -> replay verification)
npm run cli -- verify f-1 --mode baseline --confirm --json
npm run cli -- verify f-1 --mode replay --worktree fix-idor-01 --access-mode workspace --confirm --json

# PQC crypto-agility audit, Whole-Doc OCR ingestion & Showcase Diagnostics (0.1.5)
npm run cli -- doctor
npm run cli -- demo --out ./karo-demo
npm run cli -- audit pqc https://staging.example.com
npm run cli -- ocr ingest ./reports/legacy-vapt.pdf --provider local-text
npm run cli -- ocr ingest ./reports/page.png --provider unlimited-ocr --endpoint http://127.0.0.1:10000

# Export and independently verify a hybrid Ed25519 + NIST ML-DSA-65 signed evidence bundle
npm run cli -- evidence export
npm run cli -- evidence verify .karo\evidence\<bundle-id> --require-pqc --expect-pqc-key <sha256Hex>

# Launch Desktop UI in dev mode
npm run dev
```

## Closed-Loop Patch Verification (0.1.3)

- **No LLM self-attestation:** `record_finding` initializes `pocVerified: false` and `verificationStatus: 'open'`. Models cannot mark their own fixes verified.
- **Deterministic transitions:** `open -> patched -> verified | regression`. Linking non-empty git changes in `.karo/worktrees/<slug>` transitions to `patched`; only deterministic execution of `verify_finding_patch`, UI `Proof & Diff`, or `karo verify` can mark `verified` or `regression`.
- **Two verified check kinds (`pocSpec`):**
  - `http_poc`: Scoped HTTP probe validated via `validateNavigationHop` with Node socket `lookup` IP pinning (preserving TLS SNI) checking `expectVulnerable` vs `expectPatched`.
  - `worktree_command`: Command executed inside `.karo/worktrees/<slug>` (`shell: false`), validated via `ScopeEngine.evaluateCommand(cmd, accessMode)` and `ApprovalGate` (requires `workspace` or `full`).
- **Legacy compatibility:** Existing 0.1.0-0.1.2 `.karo/findings.json` files load automatically without a manual migration step.

## Scoped Scanners & Egress Enforcement (0.1.2 - 0.1.4)

Karo ships seven fixed presets — `httpx`, `nuclei`, `ffuf`, `nmap`, `semgrep`, `gitleaks`, and `osv` — with a deliberately narrow contract:

- **No model-supplied flags.** Argv is built from fixed constants plus schema-clamped bounds.
- **Absolute binary paths only.** PATH lookup is rejected and `probeScannerVersion` uses per-tool flags (`-version`, `-V`, `--version`, `version`).
- **Connect-time Validating Egress Proxy (`0.1.4`):** `httpx`, `nuclei`, and `ffuf` receive an isolated per-run loopback proxy (`127.0.0.1` + per-run `Proxy-Authorization` Basic token checked with `timingSafeEqual`) that runs `validateNavigationHop` + IP pinning on both plain HTTP requests and HTTPS `CONNECT` tunnels before upstream TCP connections open—closing DNS-rebinding TOCTOU without installing a TLS MITM root CA. Only the redacted `safeUrl` and counters are logged.
- **`ffuf` bounds:** Single URL target (`targets.length === 1`), `FUZZ` allowed only in path/query, **redirects disabled (`-r` omitted)**, `<= 20 req/s`, `-t <= 10`, `-json`, and operator `ffufWordlistsDir` containment (non-symlink file, `<= 5 MiB`, `<= 5,000` lines; zero downloads).
- **`nmap` bounds:** Unprivileged TCP connect scan only (`-sT -n -oX -`, zero OS detection or NSE scripts), `/28`-`/32` CIDR expansion checked per IP (`<= 16` hosts), IPv4 vs IPv6 `-6` split, bounded ports (`<= 100` expanded ports or `--top-ports 100`), `--max-rate 50`, `--host-timeout 15s`, and a pure-TS XML extractor rejecting `<!DOCTYPE`/`<!ENTITY`.
- **SAST / Secrets / CVE (`semgrep`, `gitleaks`, `osv`):** Repo-contained non-symlink paths only (`normalizeRepoScanTargets`), `--metrics=off --disable-version-check` with local `semgrepRulesDir`, `--no-git --redact` with explicit `Secret` scrubbing in `parseGitleaksJson`, and offline lockfile/tree scanning in `osv`.

## SQLite WAL Persistence & Verified Playbooks (0.1.4)

- Findings and verification history are stored transactionally in `.karo/karo.sqlite` via built-in `node:sqlite` (`WAL` mode + `busy_timeout = 5000`), auto-importing legacy `.karo/findings.json` on first open and mirroring `.karo/findings.json` for `'karo-evidence/1'` bundle parity.
- **Fail-closed self-improvement loop (`.karo/playbooks/`):** Deterministic `replay` passes reaching `'verified'` promote secret-redacted fix lessons into `.karo/playbooks/verified/<id>.md`; failed replays/regressions append to `.karo/playbooks/regressions.jsonl`. Agents can query read-only `search_playbooks` (output wrapped in `<untrusted_target_response>`) but cannot self-promote unverified fixes.

## Hybrid PQC Evidence, Compliance & Whole-Doc OCR (0.1.5)

- **Hardened ScopeEngine & Property Verification (`src/core/scope/scopeEngine.ts`):** Enforces bracketed/bare IPv6 normalization, `user:pw@` userinfo separation, label (`<= 63`) / FQDN (`<= 253`) bounds, multi-dot & double-percent-decode rejection (`/%252e%252e/`), backslash authority rejection, closed `ScopeReasonCode` enums, `ScopedTarget` branded types, and `500`-iteration `fast-check` fuzz invariants.
- **Hybrid Post-Quantum Evidence (`karo-evidence/2`):** Signs every exported manifest with both **Ed25519** (`manifest.sig`) and **NIST FIPS 204 ML-DSA-65** (`manifest.pqc.sig`, verified natively via Node `>=24` / Electron `>=45` `node:crypto`) over domain-separated canonical bytes (`KARO-EVIDENCE-V2\n`), refusing downgrade stripping of `manifest.pqc.sig` while retaining verification for historical `karo-evidence/1` bundles unless `--require-pqc` is specified.
- **Auditor & Regulatory Evidence Deliverables:** Exports per-finding standalone reproduction scripts (`repro/<id>.sh`, `repro/<id>.ps1`), root-cause deduplicated finding clusters, an honest `coverage.json` Coverage Gap Map, and **DPDP Act 2023 / CERT-In / PCI DSS 4.0 / SOC 2 / CNSA 2.0** mappings inside `report.md` and script-free `report.html`.
- **Deterministic PQC Auditor (`karo audit pqc`):** Audits repo X.509/PEM certificates, legacy TLS versions, classical JWT signing (`RS256`/`ES256`/`alg:none`), and weak SHA-1/MD5 digests, plus SSRF-safe DNS-pinned HTTPS TLS inspection.
- **Whole-Document OCR Ingestion (`karo ocr ingest`):** Supports offline `local-text` (literal PDF streams + Markdown/text), loopback [baidu/Unlimited-OCR](https://github.com/baidu/Unlimited-OCR) (`Unlimited-OCR-2`, MIT License), local Ollama `glm-ocr`, and fail-closed `--cloud-opt-in` AIRouter vision models—wrapping OCR text inside `<untrusted_target_response>` and filtering out-of-scope targets via `ScopeEngine` before recording draft findings.

## Verifiable Evidence Bundles

`karo evidence export` writes a bundle containing redacted findings, worktree patches (git status + diff), scoped-scanner evidence, and the hash-chained audit ledger. `manifest.json` records the SHA-256 and size of every file and is signed with the engagement's Ed25519 key (`.karo/keys/evidence.key`, created on first export). `report.md` and a script-free `report.html` are included for presentation.

`karo evidence verify <dir>` recomputes every hash, re-walks the audit chain, verifies the signature, and rejects unlisted files and symlinks. To bind a bundle to an identity, pin the public key out of band and pass `--expect-key <hex>`.

Trust boundary: the signature proves the bundle was not modified after export. It does not prove the exporting workspace was uncompromised before export. The signing seed lives at `.karo/keys/evidence.key`; protect the workspace with OS user permissions and treat that file like any other private key.

## Key Security Guarantees

- **Strict Scope Gate (`src/core/scope/`):** Denylist always overrides allowlist; loopback/private SSRF ranges blocked by default unless explicitly allowlisted; unbalanced/chained shell tokens rejected.
- **Browser Network Lock (`src/main/index.ts`):** Built-in `WebContentsView` isolates target cookies in a dedicated partition (`karo-target`) and intercepts `webRequest.onBeforeRequest` to block out-of-scope navigation or tracker leaks.
- **Fail-Closed Audit Ledger (`src/core/audit/auditLedger.ts`):** Every allow/block decision is redacted for secrets and SHA-256 hash-chained into `.karo/audit.jsonl`.
- **Isolated Patching (`src/core/git/worktreeManager.ts`):** Fixes happen exclusively inside isolated `karo/fix-*` Git worktrees via `execFile` (`shell: false`), keeping `main` clean.
- **Scoped Scanner Sandbox (`src/core/scanners/`):** Fixed `httpx`/`nuclei` presets reject PATH lookup and model flags, revalidate scope/DNS before launch, disable Interactsh and redirects, cap output and runtime, and kill the process tree on timeout, abort, or overflow.
- **Tamper-Evident Evidence (`src/core/evidence/`):** SHA-256 file manifests, Ed25519 signatures, audit-chain re-walks, script-free HTML reports, and rejection of unlisted files or symlinks during verification.

## Documentation

- [ARCHITECTURE_MAP.md](ARCHITECTURE_MAP.md)
- [TECHNICAL_SOP.md](TECHNICAL_SOP.md)
- [SECURITY.md](SECURITY.md)
