# Karo Architecture Map

## Why Karo Is Split Into 4 Layers

Karo separates **pure domain security logic** from **Electron OS/UI bindings** so the exact same scope engine, audit ledger, and AI runner work identically in headless CI/CLI and the native Desktop shell.

1. **`src/shared/` — Domain Contracts (`schemas.ts`, `ipc.ts`)**
   - Shared Zod schemas (`ScopeConfig`, `AuditEntry`, `FindingItem`, `HeaderAuditReport`, `AccessMode`, `EffortLevel`).
   - Strict typed IPC channel definitions between Electron Main and Renderer.
2. **`src/core/` — Framework-Free Security & Execution Core**
   - `security/sanitizer.ts`: Secret redaction (`sk-*`, `Bearer`, `AKIA`, cookies, URL credentials) + OWASP LLM01 `<untrusted_target_response>` XML boundary wrapping.
   - `scope/scopeEngine.ts`: Path canonicalization (`fs.realpathSync` + lexical containment), CIDR/host allowlist & denylist matcher, command shell-injection blocker, and 3-tier access mode (`read-only | workspace | full`) evaluator.
   - `audit/auditLedger.ts`: Append-only SHA-256 hash-chained `.karo/audit.jsonl` writer and integrity verifier (`verifyAuditLedger`).
   - `browser/headerAudit.ts`: Passive HTTP header & `Set-Cookie` security analyzer (`CSP`, `HSTS`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `CORS`, `HttpOnly/Secure/SameSite`).
   - `git/worktreeManager.ts`: Isolated `git worktree` creation, diff retrieval, and clean teardown using `execFile` (`shell: false`).
   - `scanners/scannerPresets.ts`: Pure preset logic — target normalization (`httpx`/`nuclei`/`ffuf`/`nmap`/`semgrep`/`gitleaks`/`osv`), rate/timeout/port clamping, fixed argv construction, secret-scrubbed JSON/XML parsing, and scope-filtered summaries.
   - `scanners/scannerRunner.ts`: Absolute-path binary resolution + SHA-256 hashing, isolated environment (`extraEnv` without overwriting sandboxed dirs), capped stdout/stderr, wall-clock timeout, abort support, and Windows process-tree kill.
   - `network/egressProxy.ts`: Ephemeral `127.0.0.1` connect-time HTTP/CONNECT proxy with per-run timing-safe auth token, hop DNS/CIDR validation, and IP pinning (no MITM root CA).
   - `agent/findingsSqliteStore.ts`: Transactional `node:sqlite` WAL findings & verification store with automatic `0.1.0`-`0.1.3` `.karo/findings.json` migration and mirror writes.
   - `playbooks/playbookStore.ts`: Fail-closed `.karo/playbooks/` verified-fix promotion and regression trace logger (`search_playbooks` read-only tool).
   - `evidence/evidenceBundle.ts`: SHA-256 file manifests, Ed25519 signing, audit-chain verification, script-free HTML/Markdown reports, and independent bundle verification with key pinning.
   - `ai/routerClient.ts`: OpenAI-compatible client restricted to HTTPS allowlisted hosts (`https://api.airouter.in/v1` or loopback `http://127.0.0.1:11434/v1` Ollama) with `redirect: 'error'` and key redaction.
3. **`src/cli/` — Headless CLI (`karo`)**
   - Zero-Electron entry point built to `out/cli/index.js` for terminals, Docker sandboxes, and CI pipelines.
4. **`src/main/`, `src/preload/`, `src/renderer/` — Obsidian Desktop Shell**
   - **Main:** Electron `BrowserWindow` (`contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`), DPAPI `safeStorage` KeyVault, scoped command runner (`shell: false`), and embedded `WebContentsView` with `webRequest` scope lock + live passive header analysis.
   - **Preload:** Minimal `contextBridge` API (`window.karoApi`).
   - **Renderer:** 3-pane Obsidian UI (`#08080A`/`#0A0A0A`, `1px` `rgba(255,255,255,0.08)` borders): Scope & Files Rail, Scoped Chat + 3-Pill Prompt Bar (`Access`, `Model + Effort`, `Scope`), and 4-Tab Workbench (`Browser`, `Terminal`, `Proof & Diff`, `Jobs`).
