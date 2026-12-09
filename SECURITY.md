# Security Policy & Boundaries

## Supported Versions & Vulnerability Disclosure

| Version | Supported |
|---------|-----------|
| `0.2.x` | Active security updates & fixes |
| `< 0.2.0` | End of life — upgrade via `karo migrate` |

### Reporting a Vulnerability (Private Disclosure & SLA)

If you discover a security vulnerability in Karo itself (such as ScopeEngine bypass, command/argument injection, worktree path escape, browser partition leak, credential disclosure, or evidence verification bypass):

- **Do NOT open a public GitHub issue or publish exploit details prematurely.**
- Report privately via **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) or email **`security@bhaaratxa.com`** with steps to reproduce and affected commit/version.
- **Response SLA**:
  - **Initial acknowledgment:** within **48 hours**.
  - **Triage & severity confirmation:** within **7 calendar days**.
  - **Coordinated patch & release advisory:** target **30 days** for high/critical issues.

## Authorized Scope & Trust Model

Karo is engineered strictly for **authorized security assessments** on repositories and targets you own or have written authorization to test.

1. **Out-of-Scope Target Prevention:** `ScopeEngine` denies by default when `allowedTargets` is configured, prioritizes `deniedTargets` over `allowedTargets`, and blocks loopback/link-local/RFC1918 SSRF ranges unless explicitly declared in `allowedTargets`.
2. **Browser Sandbox Isolation:** The built-in Electron `WebContentsView` uses an isolated partition (`karo-target`), `sandbox: true`, `contextIsolation: true`, blocks `file://` and non-HTTP(S) schemes, and intercepts `onBeforeRequest` against active scope rules.
3. **Command & Path Injection Defense:** All Git and workspace subprocesses use `execFile` / `spawn` with argument arrays and `shell: false`. Path containment checks both lexical normalization and `fs.realpathSync` to block symlink escapes and `../` traversal.
4. **Indirect Prompt Injection (OWASP LLM01):** Untrusted HTTP bodies and tool outputs are truncated, stripped of conflicting closing XML delimiters, and isolated inside `<untrusted_target_response>` tags before LLM inference.
5. **Credential Custody & Secret Validation:** Desktop storage uses OS `safeStorage` (DPAPI / Keychain / libsecret) in write-only mode—never sent back to the renderer UI or logs. `karo secrets validate` hashes candidates with SHA-256 (`valueHash` + `last4` only), restricts checks to per-provider allowlisted API hosts inside scope, and runs offline safely unless `--online --confirm` is supplied.
6. **Connect-Time Egress Proxy & Scanners (`src/core/scanners/`, `src/core/network/egressProxy.ts`):** Only fixed presets (`httpx`, `nuclei`, `ffuf`, `nmap`, `semgrep`, `gitleaks`, `osv`) are allowed with pinned absolute paths. HTTP/CONNECT traffic validates DNS-pinned IPs through `ValidatingEgressProxy` before connect.
7. **Assertion Engine, Bypass Sweep & Cache Probe (`src/core/verify/`, `src/core/bypass/`, `src/core/cache/`):** Active bypass and cache probes enforce `ScopeEngine`, redirect host re-checks, `--confirm` gates, central timeouts, `429 Retry-After` throttling, and `karo:generated` human-edit safeguards.
8. **Hybrid PQC Evidence Integrity (`src/core/evidence/`):** Signed `karo-evidence/2` bundles carry SHA-256 manifests over every file (including ledger-anchored bypass, cache, secret, and impact reports) signed with both `Ed25519` and **NIST FIPS 204 `ML-DSA-65`** with downgrade rejection.
9. **Local Threat Surface Documentation:** See [docs/threat-model.md](docs/threat-model.md) for Karo's self-threat model and operational mitigations.
