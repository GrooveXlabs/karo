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
npm run cli -- scope scanners --mode presets --httpx C:\tools\httpx.exe --nuclei C:\tools\nuclei.exe --ffuf C:\tools\ffuf.exe --nmap C:\tools\nmap.exe --templates C:\tools\nuclei-templates --wordlists C:\tools\wordlists
npm run cli -- scan httpx https://staging.example.com --confirm
npm run cli -- scan ffuf https://staging.example.com/FUZZ --wordlist common.txt --rate 10 --confirm
npm run cli -- scan nmap staging.example.com --ports 80,443,8080 --confirm

# Deterministically verify a recorded finding (baseline failure -> worktree fix -> replay verification)
npm run cli -- verify f-1 --mode baseline --confirm --json
npm run cli -- verify f-1 --mode replay --worktree fix-idor-01 --access-mode workspace --confirm --json

# Export and independently verify a signed evidence bundle
npm run cli -- evidence export
npm run cli -- evidence verify .karo\evidence\<bundle-id>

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

## Scoped Scanners (0.1.2 - 0.1.3)

Karo ships four fixed presets — `httpx`, `nuclei`, `ffuf`, and `nmap` — with a deliberately narrow contract:

- **No model-supplied flags.** Argv is built from fixed constants plus schema-clamped bounds.
- **Absolute binary paths only.** PATH lookup is rejected and `probeScannerVersion` uses per-tool flags (`-version`, `-V`, `--version`).
- **`ffuf` bounds:** Single URL target (`targets.length === 1`), `FUZZ` allowed only in path/query, **redirects disabled (`-r` omitted)**, `<= 20 req/s`, `-t <= 10`, `-json`, and operator `ffufWordlistsDir` containment (non-symlink file, `<= 5 MiB`, `<= 5,000` lines; zero downloads).
- **`nmap` bounds:** Unprivileged TCP connect scan only (`-sT -n -oX -`, zero OS detection or NSE scripts), `/28`-`/32` CIDR expansion checked per IP (`<= 16` hosts), IPv4 vs IPv6 `-6` split, bounded ports (`<= 100` expanded ports or `--top-ports 100`), `--max-rate 50`, `--host-timeout 15s`, and a pure-TS XML extractor rejecting `<!DOCTYPE`/`<!ENTITY`.
- **E1 DNS-rebind mitigation:** `nmap -n` runs against pre-validated IPs (`ipToHostMap` preserves hostname attribution in summaries) and `http_poc` pins Node socket `lookup`. HTTPS external binaries (`httpx`, `nuclei`, `ffuf`) keep hostnames so TLS SNI/certificate validation remains intact and carry a residual connect-time DNS-rebinding disclosure until an egress proxy is added in 0.1.4.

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
