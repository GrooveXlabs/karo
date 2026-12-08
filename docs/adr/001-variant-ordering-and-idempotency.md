# ADR-001: Bypass Variant Ordering, Content-Hash IDs & Idempotency (`§8`)

- **Status**: Proposed (Phase 0)
- **Context**: `karo fix-bypass --run <id> [--max-variants 40] [--dry-run]` replays deterministic bypass transforms against a patched endpoint to ensure a fix does not merely block one surface encoding while leaving trivial bypasses open.
- **Decision**:
  1. **Fixed Deterministic Transform Order**: Variants are generated in a canonical, fixed pipeline order (no randomized fuzzing, no genetic/ML WAF mutation search per §18):
     - Path normalization variants (double slash `//`, `/./`, trailing `/`, case fold, semicolon matrix `/path;foo`)
     - URL encoding variants (single percent-encode, uppercase hex `%2e`, query-param duplication/HPP)
     - HTTP method & override variants (`HEAD`, `POST`, `X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`)
     - Header spoofing / auth-strip variants (`X-Forwarded-For: 127.0.0.1`, `Authorization` omitted/case-mutated, `Content-Type` switch)
     - Basic GraphQL body/auth transform (query-param vs JSON POST body wrapping, auth header drop — strictly scoped per §8/R2, without schema diffing)
  2. **Content-Hash Variant IDs**: Each variant receives a deterministic `id = sha256(canonicalJson({ findingId, transformName, method, url, headers, body })).slice(0, 16)`. Re-running `karo fix-bypass` produces identical variant IDs and overwrites `bypass/<id>.json` idempotently.
  3. **Strict Budgets & Scope Gate**: Capped at `--max-variants` (default/max `40`) and `120s` wall-clock cap. Every mutated URL/hop MUST pass `ScopeEngine.isTargetAllowed` and `validateNavigationHop` BEFORE opening a socket (`out_of_scope` classification if blocked).
  4. **Classification Taxonomy**: Every variant classifies strictly via deterministic matchers (`survives | covered | inconclusive | different_service | out_of_scope`) — never LLM adjudication.
- **Consequences**: Identical inputs yield bit-identical variant IDs and reproducible `bypass/<id>.json` artifacts; `--dry-run` emits the ordered variant plan without sending network traffic.
