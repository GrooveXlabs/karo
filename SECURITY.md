# Security Policy & Boundaries

## Supported Scope

Karo is engineered strictly for **authorized security assessments** on repositories and targets you own or have written authorization to test.

## Threat Model & Enforced Controls

1. **Out-of-Scope Target Prevention:** `ScopeEngine` denies by default when `allowedTargets` is configured, prioritizes `deniedTargets` over `allowedTargets`, and blocks loopback/link-local/RFC1918 SSRF ranges unless explicitly declared in `allowedTargets`.
2. **Browser Sandbox Isolation:** The built-in Electron `WebContentsView` uses an isolated partition (`karo-target`), `sandbox: true`, `contextIsolation: true`, blocks `file://` and non-HTTP(S) schemes, and intercepts `onBeforeRequest` against active scope rules.
3. **Command & Path Injection Defense:** All Git and workspace subprocesses use `execFile` / `spawn` with argument arrays and `shell: false`. Path containment checks both lexical normalization and `fs.realpathSync` to block symlink escapes and `../` traversal.
4. **Indirect Prompt Injection (OWASP LLM01):** Untrusted HTTP bodies and tool outputs are truncated, stripped of conflicting closing XML delimiters, and isolated inside `<untrusted_target_response>` tags before LLM inference.
5. **Credential Custody:** API keys stored via Electron Desktop use OS `safeStorage` (Windows DPAPI) in write-only mode—never sent back to the renderer UI or printed to logs.
