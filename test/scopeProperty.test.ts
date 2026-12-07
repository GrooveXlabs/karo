import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import fc from 'fast-check';
import { afterEach, describe, expect, it } from 'vitest';
import type { ScopeConfig } from '@shared/schemas';
import { ScopeEngine, matchesTargetRule, normalizeIpOrHost } from '@core/scope/scopeEngine';

const tmpDirs: string[] = [];

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop();
    if (dir && fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeEngine(patch: Partial<ScopeConfig> = {}): ScopeEngine {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-prop-'));
  tmpDirs.push(dir);
  return new ScopeEngine({
    version: 1,
    engagementName: 'prop-test',
    repoRoot: dir,
    allowedTargets: ['*.example.com', '10.10.0.0/24', 'user'],
    deniedTargets: ['db.example.com', '10.10.0.99'],
    allowPrivateNetwork: false,
    browserCapability: 'read-only',
    screenshotEgress: 'deny',
    scannerMode: 'off',
    scannerBinaries: {},
    createdAt: new Date().toISOString(),
    ...patch,
  });
}

describe('ScopeEngine Adversarial Matrix & fast-check Invariants', () => {
  it('enforces the adversarial host, authority, IPv6, encoding, and wildcard bypass matrix', () => {
    const engine = makeEngine();
    const cases: Array<{ input: string; allowed: boolean; reasonCode?: string }> = [
      { input: 'api.example.com', allowed: true, reasonCode: 'OK' },
      { input: 'deep.sub.example.com', allowed: true, reasonCode: 'OK' },
      { input: 'example.com', allowed: false, reasonCode: 'APEX_NOT_LISTED' },
      { input: 'example.com.evil.com', allowed: false, reasonCode: 'NOT_IN_SCOPE' },
      { input: 'evilexample.com', allowed: false, reasonCode: 'NOT_IN_SCOPE' },
      { input: 'API.EXAMPLE.COM', allowed: true, reasonCode: 'OK' },
      { input: 'api.example.com.', allowed: true, reasonCode: 'OK' },
      { input: 'api.example.com..', allowed: false, reasonCode: 'MALFORMED' },
      { input: 'api.example.com:8443', allowed: true, reasonCode: 'OK' },
      { input: 'user:pw@evil.com', allowed: false, reasonCode: 'NOT_IN_SCOPE' },
      { input: 'user:pw@api.example.com', allowed: true, reasonCode: 'OK' },
      { input: 'https://api.example.com/v1/users', allowed: true, reasonCode: 'OK' },
      { input: 'https://api.example.com/%2e%2e/admin', allowed: false, reasonCode: 'PATH_TRAVERSAL' },
      { input: 'https://api.example.com/%252e%252e/admin', allowed: false, reasonCode: 'DOUBLE_ENCODED_PATH' },
      { input: '10.10.0.42', allowed: true, reasonCode: 'OK' },
      { input: '10.10.0.99', allowed: false, reasonCode: 'EXPLICIT_DENY' },
      { input: '10.11.0.42', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: '[fe80::1%eth0]', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: '::1', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: '0.0.0.0', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: 'http://127.0.0.1:8080', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: '0177.0.0.1', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: '2130706433', allowed: false, reasonCode: 'PRIVATE_OR_LOOPBACK' },
      { input: 'http://[::ffff:169.254.169.254]/latest', allowed: false, reasonCode: 'CLOUD_METADATA' },
      { input: 'file:///etc/passwd', allowed: false, reasonCode: 'SCHEME_NOT_ALLOWED' },
      { input: 'gopher://api.example.com', allowed: false, reasonCode: 'SCHEME_NOT_ALLOWED' },
      { input: 'javascript:alert(1)', allowed: false, reasonCode: 'SCHEME_NOT_ALLOWED' },
      { input: '', allowed: false, reasonCode: 'MALFORMED' },
      { input: 'api.example.com\r\nHost: evil.com', allowed: false, reasonCode: 'MALFORMED' },
      { input: `${'a'.repeat(250)}.example.com`, allowed: false, reasonCode: 'TOO_LONG' },
      { input: '*', allowed: false, reasonCode: 'AMBIGUOUS' },
      { input: 'api.example.com\\@evil.com', allowed: false, reasonCode: 'AMBIGUOUS' },
      { input: 'http://xn--exmple-cua.example.com', allowed: true, reasonCode: 'OK' },
    ];

    for (const c of cases) {
      const res = engine.isTargetAllowed(c.input);
      expect(res.allowed, `input=${JSON.stringify(c.input)} reason=${res.reason}`).toBe(c.allowed);
      if (c.reasonCode) {
        expect(res.reasonCode, `input=${JSON.stringify(c.input)}`).toBe(c.reasonCode);
      }
    }

    const idnRes = engine.isTargetAllowed('http://exämple.example.com');
    expect(idnRes.warnings).toContain('HOMOGRAPH_SUSPECT');

    // Command guard catches bare userinfo & loopback IPv6/port targets
    expect(engine.evaluateCommand('curl user:pw@evil.com', 'workspace').allowed).toBe(false);
    expect(engine.evaluateCommand('curl 127.0.0.1:8080', 'workspace').allowed).toBe(false);
    expect(engine.evaluateCommand('curl [::1]:8080', 'workspace').allowed).toBe(false);
  });

  it('satisfies fast-check total, idempotent, suffix-safe, case/dot, and userinfo invariants', () => {
    const engine = makeEngine({ allowedTargets: ['*.example.com', 'allowed.acme.test', 'user'] });
    const hostLabel = fc.stringMatching(/^[a-z][a-z0-9-]{1,12}$/);

    // 1. Totality + Purity: arbitrary fuzz strings never throw and yield deterministic decisions
    fc.assert(
      fc.property(fc.string(), (raw) => {
        const d1 = engine.isTargetAllowed(raw);
        const d2 = engine.isTargetAllowed(raw);
        expect(d1.allowed).toBe(d2.allowed);
        expect(d1.reasonCode).toBe(d2.reasonCode);
        expect(typeof d1.reason).toBe('string');
      }),
      { numRuns: 500 }
    );

    // 2. Normalization idempotency across arbitrary strings
    fc.assert(
      fc.property(fc.string(), (raw) => {
        const once = normalizeIpOrHost(raw);
        const twice = normalizeIpOrHost(once);
        expect(twice).toBe(once);
      }),
      { numRuns: 500 }
    );

    // 3. Suffix bypass immunity: *.example.com never admits <anything>.example.com.<evilTld>
    fc.assert(
      fc.property(hostLabel, hostLabel, (sub, evilTld) => {
        fc.pre(evilTld !== 'com');
        const candidate = `https://${sub}.example.com.${evilTld}/path`;
        expect(engine.isTargetAllowed(candidate).allowed).toBe(false);
      }),
      { numRuns: 500 }
    );

    // 4. Case + single trailing dot equivalence vs double trailing dot rejection
    fc.assert(
      fc.property(hostLabel, (sub) => {
        const lower = `${sub}.example.com`;
        const upperDot = `${sub.toUpperCase()}.EXAMPLE.COM.`;
        const doubleDot = `${sub}.example.com..`;
        expect(engine.isTargetAllowed(lower).allowed).toBe(true);
        expect(engine.isTargetAllowed(upperDot).allowed).toBe(true);
        expect(engine.isTargetAllowed(doubleDot).allowed).toBe(false);
        expect(matchesTargetRule(lower, '*.example.com')).toBe(true);
      }),
      { numRuns: 300 }
    );

    // 5. Bare userinfo smuggling immunity: user:pw@<outside> never uses allowedTargets=['user']
    fc.assert(
      fc.property(hostLabel, hostLabel, (evilHost, tld) => {
        const outside = `${evilHost}.${tld}`;
        fc.pre(!outside.endsWith('.example.com') && outside !== 'allowed.acme.test');
        expect(engine.isTargetAllowed(`user:secret@${outside}`).allowed).toBe(false);
      }),
      { numRuns: 300 }
    );
  });
});
