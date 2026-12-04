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

# Launch Desktop UI in dev mode
npm run dev
```

## Key Security Guarantees

- **Strict Scope Gate (`src/core/scope/`):** Denylist always overrides allowlist; loopback/private SSRF ranges blocked by default unless explicitly allowlisted; unbalanced/chained shell tokens rejected.
- **Browser Network Lock (`src/main/index.ts`):** Built-in `WebContentsView` isolates target cookies in a dedicated partition (`karo-target`) and intercepts `webRequest.onBeforeRequest` to block out-of-scope navigation or tracker leaks.
- **Fail-Closed Audit Ledger (`src/core/audit/auditLedger.ts`):** Every allow/block decision is redacted for secrets and SHA-256 hash-chained into `.karo/audit.jsonl`.
- **Isolated Patching (`src/core/git/worktreeManager.ts`):** Fixes happen exclusively inside isolated `karo/fix-*` Git worktrees via `execFile` (`shell: false`), keeping `main` clean.

## Documentation

- [ARCHITECTURE_MAP.md](ARCHITECTURE_MAP.md)
- [TECHNICAL_SOP.md](TECHNICAL_SOP.md)
- [SECURITY.md](SECURITY.md)
