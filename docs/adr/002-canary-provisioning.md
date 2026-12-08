# ADR-002: Canary Provisioning & Cache Probe Safety (`§9`)

- **Status**: Proposed (Phase 0)
- **Context**: `karo cache-probe --url <u> [--canary <h>] [--confirm]` detects Web Cache Deception (e.g., `/account/profile/nonexistent.css` cached publicly) and Web Cache Poisoning (unkeyed header reflection stored in a shared cache).
- **Decision**:
  1. **Ephemeral Per-Run Canary Tokens**: When `--canary` is omitted, Karo generates a cryptographically random, benign, non-executing ASCII canary (`karocn-<12hex>`) and cache-buster query token (`_kcb=<12hex>`) so probes never collide with real user traffic or inject executable XSS payloads.
  2. **Strict Probe Cap**: Maximum `3` HTTP probe sequences per path (`§9`, `§15`), gated behind `--confirm` (active network probe) and `ScopeEngine` + `validateNavigationHop` before socket open.
  3. **Conservative Deterministic Classification**:
     - Cache Deception: `cached | not_cached | deception_possible | deception_confirmed` (only `deception_confirmed` when baseline unauthenticated response differs or `Cache-Control: public`/`X-Cache: HIT` confirms sensitive authenticated state is served to an unauthenticated second fetch).
     - Cache Poisoning: `poison_confirmed` ONLY when an unkeyed header canary sent on Request 1 (with cache-buster) is observed in Request 2 WITHOUT the unkeyed header. If reflected in Request 1 only (not persisted in Request 2), classify strictly as `reflection + unverifiable`.
  4. **Zero-Network Unit Tests**: All unit tests inject mock `fetchFn` / loopback test servers; live network access is forbidden in unit tests.
- **Consequences**: Eliminates false-positive poisoning claims while keeping probe counts bounded (`<= 3` per path) and safe for staging targets.
