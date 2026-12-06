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
npm run cli -- scope scanners --mode presets --httpx C:\tools\httpx.exe --nuclei C:\tools\nuclei.exe --templates C:\tools\nuclei-templates
npm run cli -- scan httpx https://staging.example.com --confirm

# Export and independently verify a signed evidence bundle
npm run cli -- evidence export
npm run cli -- evidence verify .karo\evidence\<bundle-id>

# Launch Desktop UI in dev mode
npm run dev
```

## Scoped Scanners (0.1.2)

Karo ships two fixed presets — `httpx` and `nuclei` — with a deliberately narrow contract:

- **No model-supplied flags.** Argv is built from fixed constants plus schema-clamped numbers (rate 1–30/s, timeout 5–60 s). Targets are passed through a file (`-l`), never interpolated into flags.
- **Absolute binary paths only.** PATH lookup is rejected because `httpx` on PATH is commonly Python's HTTP client, not ProjectDiscovery's scanner.
- **Pre-launch revalidation.** Every target passes the scope engine and per-hop DNS/CIDR SSRF checks before approval, then again immediately before spawn.
- **No external callbacks or redirects.** `nuclei` always runs with `-no-interactsh` and `-disable-redirects`; templates come from a local operator directory and are never downloaded.
- **Explicit approval per run.** The desktop requires the interactive ApprovalGate; the CLI requires `--confirm`. Off-scope results are withheld from the model, and only whitelisted fields (no response bodies) are retained.
- **Hard limits.** 20 targets, 90 s process wall clock, 2 MiB stdout, 64 KiB stderr, and process-tree kill on timeout, abort, or cap overflow. Binary SHA-256 and version are recorded in the audit ledger and scan evidence.

Residual risk (HIGH, accepted for 0.1.2, deferred to 0.1.3): DNS may be rebound between Karo's validation and the scanner's own per-connection resolution. Karo cannot claim connect-time SSRF enforcement; only scan targets you are authorized to test and do not treat the scope gate as an SSRF boundary against an adversary who controls target DNS. A validating proxy or OS-level egress policy is required to close this.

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
