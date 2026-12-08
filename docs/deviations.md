# Karo v0.2.0 Phase 0 — Repo vs Spec Deviations & Spec Tensions

**Rule**: Repository reality (`v0.1.5` ground truth at `44cc492`) wins over specification assumptions. Every deviation and §18 boundary tension is logged here before implementation begins.

## 1. Repository Ground-Truth Deviations

| ID | Topic | Spec Expectation | Repo Reality (`v0.1.5`) | Resolution for v0.2.0 |
| --- | --- | --- | --- | --- |
| DEV-01 | Config version field | `schemaVersion` field in config | `ScopeConfigSchema` in `src/shared/schemas.ts:73` uses `version: z.literal(1)` and `.karo/karo.scope.json` persists `version: 1`. | Accept both `version: 1` (legacy v0.1.x) and `schemaVersion` in Zod schema; `karo migrate` upgrades `version: 1` -> `schemaVersion: 2` with backup while preserving `version` compatibility during the 2-minor deprecation window. |
| DEV-02 | Licensing & Branding | Pure Apache-2.0 Open Source | `package.json:4` and `README.md:3` describe Karo as `"Open-Core"`; root `LICENSE` file does not exist yet (though `package.json:6` specifies `"license": "Apache-2.0"`). | Replace `"Open-Core"` branding with pure Apache-2.0 Open Source across `package.json`, `README.md`, and docs; add root Apache-2.0 `LICENSE` and `CHANGELOG.md`. |
| DEV-03 | Desktop IPC channel name | UI updates live on finding verification | `src/main/index.ts:821` emits `'karo:findings'`, while `src/preload/index.ts:53` and lines `872, 921, 1030` emit/listen on `'karo:findings-changed'`. | Change `src/main/index.ts:821` to emit `'karo:findings-changed'` and cover with an automated IPC channel consistency test. |
| DEV-04 | Exit code contract | §4 exit codes `0`–`5` | `src/cli/index.ts` uses ad-hoc `process.exitCode = 1` or `2` (`verify`, `scan`, `scope check`). | Introduce `src/errors/codes.ts` mapping typed error classes and gate/verify outcomes to exit codes `0`–`5`, keeping `karo gate` and CLI commands strictly aligned. |
| DEV-05 | SQLite experimental warning | Clean CLI `--json` / `--porcelain` stdout | `node:sqlite` prints `ExperimentalWarning: SQLite is an experimental feature` on `stderr` under Node `24.14.0`. | Keep `stdout` strictly pure for `--json`/`--sarif`/`--porcelain` and suppress/avoid polluting `stdout` (optionally document `NODE_NO_WARNINGS` or verify `stdout` JSON parsing cleanly in tests). |
| DEV-06 | Windows Authenticode signing | Signed Windows installers | `electron-builder.yml` has no paid Authenticode certificate configured. | Explicitly skip paid Windows Authenticode signing per R3/§6; emit deterministic SHA-256 checksums / SLSA provenance metadata instead. |
| DEV-07 | DeepSeek 0731 MCP invocation | `deepseek/deepseek-v4-flash-0731` via `airouter` | `KARO_MODELS[0]` (`src/shared/ipc.ts:19`) already defaults to `deepseek/deepseek-v4-flash-0731`. Calling `airouter_chat` during Phase 0 returned `fetch failed` (external network/API unreachable in this session); subagent tool `invoke_subagent` only accepts `inherit \| flash_lite \| flash \| pro`. | Keep `deepseek/deepseek-v4-flash-0731` as Karo's default model and document runtime subagent model enum constraint transparently. |

## 2. §18 Out-of-Scope Boundaries & Spec Tension Resolutions (R2)

All §18 items remain **strictly out of scope** and will NOT be built:
- Out-of-band (OOB) callback receiver server
- Autonomous race-condition fuzz/concurrency attack engine
- HTTP request smuggling / desync engine
- GraphQL schema/field differential analyzer
- Multi-hop attack chain graph builder
- Genetic/ML WAF mutation search engine
- `karo mcp` server
- One-click "merge-to-main" button in CLI or Desktop UI
- Standalone IDOR prober beyond §8–§12

### Logged Spec Tensions

1. **Tension T1 — GraphQL (`§8` vs `§18`)**:
   - *Conflict*: §18 forbids building a GraphQL field-diffing / introspection analyzer, while §8 specifies a basic GraphQL body/auth transform inside `karo fix-bypass`.
   - *Resolution*: Keep `§8`'s deterministic GraphQL body/auth transform (e.g., query-string vs JSON body wrapping / header-auth removal variant on an existing GraphQL PoC) strictly bounded inside the §8 transform pipeline, and include a `/graphql` endpoint in the §14 fixture app solely as a scoped test target. Do **not** build GraphQL schema introspection or field diffing.

2. **Tension T2 — Race Condition (`§14` vs `§18`)**:
   - *Conflict*: §18 forbids building an autonomous race-condition attack engine, while §14 requires a seeded race bug in the local Express + SQLite fixture app.
   - *Resolution*: Seed a realistic TOCTOU race bug (`/api/coupon/redeem` with SQLite check-then-update) in the §11.1/§14 fixture app (`test/fixtures/vuln-app/`) strictly as a scoped test target for §7/`worktree_command` assertion, §11 `--changed` impact mapping, and §12 regression test generation. Do **not** build a generic HTTP race-condition engine in `src/core/`.
