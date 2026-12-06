# Security Policy & Boundaries

## Supported Scope

Karo is engineered strictly for **authorized security assessments** on repositories and targets you own or have written authorization to test.

## Threat Model & Enforced Controls

1. **Out-of-Scope Target Prevention:** `ScopeEngine` denies by default when `allowedTargets` is configured, prioritizes `deniedTargets` over `allowedTargets`, and blocks loopback/link-local/RFC1918 SSRF ranges unless explicitly declared in `allowedTargets`.
2. **Browser Sandbox Isolation:** The built-in Electron `WebContentsView` uses an isolated partition (`karo-target`), `sandbox: true`, `contextIsolation: true`, blocks `file://` and non-HTTP(S) schemes, and intercepts `onBeforeRequest` against active scope rules.
3. **Command & Path Injection Defense:** All Git and workspace subprocesses use `execFile` / `spawn` with argument arrays and `shell: false`. Path containment checks both lexical normalization and `fs.realpathSync` to block symlink escapes and `../` traversal.
4. **Indirect Prompt Injection (OWASP LLM01):** Untrusted HTTP bodies and tool outputs are truncated, stripped of conflicting closing XML delimiters, and isolated inside `<untrusted_target_response>` tags before LLM inference.
5. **Credential Custody:** API keys stored via Electron Desktop use OS `safeStorage` (Windows DPAPI) in write-only mode—never sent back to the renderer UI or printed to logs.
6. **Scoped Scanner Isolation (`src/core/scanners/`, `src/core/network/egressProxy.ts`):** Only fixed presets (`httpx`, `nuclei`, `ffuf`, `nmap`, `semgrep`, `gitleaks`, `osv`) are permitted. Binaries must be operator-configured absolute paths (PATH lookup rejected). Network targets are normalized, scope-checked, and DNS/CIDR-validated; `httpx`/`nuclei`/`ffuf` route through Karo's ephemeral loopback `ValidatingEgressProxy` (per-run Basic token verified with `timingSafeEqual`, enforcing `validateNavigationHop` + IP pinning on HTTP & HTTPS `CONNECT` tunnels without a TLS MITM root CA). Repo scanners (`semgrep`, `gitleaks`, `osv`) enforce repo-root non-symlink containment, offline local rules (`--metrics=off`), and mandatory `Secret` scrubbing in `parseGitleaksJson`.
7. **Evidence Integrity (`src/core/evidence/`):** Exported bundles carry a SHA-256 manifest over every file, an Ed25519 signature over the manifest, and the hash-chained audit ledger. Verification recomputes hashes, re-walks the chain, checks the signature, rejects path traversal, unlisted files, and symlinks, and supports out-of-band public-key pinning. **Trust boundary:** the signature attests to integrity after export, not to the pre-export integrity of the signing workspace; the signing seed at `.karo/keys/evidence.key` must be protected with OS user permissions.
8. **Remaining Network Scanner Boundaries (`nmap`):** `nmap` runs unprivileged TCP connect scans (`-sT -n -Pn`) directly against Karo pre-resolved IPs (zero internal DNS queries, max `/28` / `16` hosts, max `100` expanded ports, zero NSE scripts). OS-level firewall/egress policy remains recommended in hostile multi-tenant environments for raw non-HTTP tool traffic.
