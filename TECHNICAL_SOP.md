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
2. Every network probe MUST verify `validateNavigationHop()` / `ScopeEngine` and write an `allow` or `block` record to `AuditLedger` (fail-closed if logging fails).
3. Any untrusted target HTTP response passed to an LLM prompt MUST go through `redactSecrets()` and `wrapUntrustedPayload()` first (OWASP LLM01 containment).
4. Findings persistence MUST use SQLite WAL (`findingsSqliteStore.ts`) + atomic `findingsStore.ts` mirror writes, per-finding verification locking (`withFindingVerifyLock`), and deterministic verification via `verifyRunner.ts` (never LLM self-attestation).
5. HTTP scanner presets (`httpx`, `nuclei`, `ffuf`) MUST route through `ValidatingEgressProxy` (`egressProxy.ts`) with raw proxy auth tokens omitted from logs, manifests, and `command.json`. Verified playbook promotion (`playbookStore.ts`) MUST occur strictly on deterministic replay passes.
6. Never commit `.karo/`, `.env`, or API tokens. Credentials belong strictly in environment variables (`AIROUTER_API_KEY`) or Electron `safeStorage` DPAPI vault.
