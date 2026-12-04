# Karo Technical SOP

## 1. Local Development & Verification Loop

```powershell
Set-Location D:\Bhaaratxa\karo
npm run typecheck
npm test
npm run build
```

## 2. Packaging on Drive D: (Preserving Drive C: Space)

Always ensure Electron caches stay on `D:` when building installers:

```powershell
$env:ELECTRON_CACHE = "D:\UserData\Cache\electron\Cache"
$env:ELECTRON_BUILDER_CACHE = "D:\UserData\Cache\electron-builder"
npm run dist:win
```

## 3. Adding New Scanners or AI Tools Safely

1. Every external tool invocation MUST pass `ScopeEngine.evaluateCommand()` before `spawn(..., { shell: false })`.
2. Every network probe MUST verify `ScopeEngine.isUrlAllowed()` and write an `allow` or `block` record to `AuditLedger` (fail-closed if logging fails).
3. Any untrusted target HTTP response passed to an LLM prompt MUST go through `redactSecrets()` and `wrapUntrustedPayload()` first (OWASP LLM01 containment).
4. Never commit `.karo/`, `.env`, or API tokens. Credentials belong strictly in environment variables (`AIROUTER_API_KEY`) or Electron `safeStorage` DPAPI vault.
