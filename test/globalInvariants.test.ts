import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { executeScopedTool } from '@core/agent/toolRegistry';
import { generateBypassVariants } from '@core/bypass/transforms';
import { migrateWorkspaceConfig } from '@core/config/configMigration';
import { runDoctorCheck } from '@core/demo/showcaseDemo';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import { createBudgetController } from '@core/execution/budgets';
import { KaroRuntime } from '@core/karoRuntime';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';
import { matchesHttpExpectation } from '@core/verify/assertionEngine';
import { CURRENT_SCHEMA_VERSION } from '@shared/schemas';

const tempDirs: string[] = [];

function makeTempRepo(): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-inv-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  const rt = new KaroRuntime(dir);
  rt.updateScope({ allowedTargets: ['127.0.0.1'], allowPrivateNetwork: true });
  return { dir, rt };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('§3 Global Invariants (§6.7 Test-as-Documentation)', () => {
  it('1. Identical inputs produce identical variant ordering, hashes, and content-derived IDs without counters or timestamps.', () => {
    const req = { findingId: 'inv-1', method: 'GET' as const, url: 'http://127.0.0.1/api/v1/orders' };
    const first = generateBypassVariants(req, 20);
    const second = generateBypassVariants(req, 20);
    expect(first.variants.map((v) => v.id)).toEqual(second.variants.map((v) => v.id));
    expect(first.variants.map((v) => v.requestHash)).toEqual(second.variants.map((v) => v.requestHash));
  });

  it('2. Claims without an objective matcher never produce a verified finding.', () => {
    const empty404 = matchesHttpExpectation({ status: 404, headers: {}, body: '' }, { status: 404 }, 'exploit_fails');
    expect(empty404.matched).toBe(false);
    expect(empty404.unproven).toBe(true);
  });

  it('3. Language models author payloads while the deterministic engine always decides verification status.', async () => {
    const { dir, rt } = makeTempRepo();
    await executeScopedTool(
      {
        repoRoot: dir,
        accessMode: 'read-only',
        engine: rt.getEngine(),
        ledger: rt.getLedger(),
        worktrees: rt.getWorktrees(),
        addFinding: (f) => rt.addFinding(f),
        auditHeaders: async () => ({ url: 'http://127.0.0.1', checkedAt: new Date().toISOString(), score: 100, checks: [] }),
      },
      'record_finding',
      JSON.stringify({ severity: 'HIGH', title: 'Claim', target: 'http://127.0.0.1', pocCommand: 'curl http://127.0.0.1', pocVerified: true })
    );
    expect(rt.getFindings()[0]?.verificationStatus).toBe('open');
    expect(rt.getFindings()[0]?.pocVerified).toBe(false);
  });

  it('4. Every bypass variant and probe enforces ScopeEngine before connect and re-checks after redirects.', async () => {
    const { rt } = makeTempRepo();
    rt.updateScope({ allowedTargets: ['allowed.example.test'], allowPrivateNetwork: false });
    await expect(
      rt.runCacheProbeUrl({
        url: 'http://169.254.169.254/latest/meta-data',
        dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
      })
    ).rejects.toThrow(/out-of-scope/i);
  });

  it('5. Central budgets and kill-switch AbortSignal halt runs cleanly across engines.', () => {
    const ac = new AbortController();
    const budget = createBudgetController({ timeoutMs: 30_000, parentSignal: ac.signal });
    ac.abort(new Error('kill-switch'));
    expect(budget.signal.aborted).toBe(true);
    budget.dispose();
  });

  it('6. Audit ledger entries append before bundle seal and the signed manifest covers every exported artifact.', async () => {
    const { dir, rt } = makeTempRepo();
    rt.getLedger().append({ actor: 'test', action: 'invariant.check', target: 'bundle', decision: 'info', reason: 'Pre-seal record' });
    const bundle = await createEvidenceBundle(dir, {
      findings: [],
      scope: rt.getScope(),
      worktrees: rt.getWorktrees(),
      ledgerPath: rt.getLedger().getPath(),
      toolVersion: '0.2.0',
    });
    fs.writeFileSync(path.join(bundle.dir, 'unlisted.txt'), 'tamper', 'utf8');
    const verified = await verifyEvidenceBundle(bundle.dir);
    expect(verified.valid).toBe(false);
  });

  it('7. Secrets, cookies, authorization headers, and token query parameters are redacted by default.', () => {
    const rawSecret = ('sk_' + 'test_karoFixtureSecret888888');
    expect(redactSecrets(`Authorization: Bearer ${rawSecret}`)).not.toContain(rawSecret);
    expect(redactUrl(`https://example.test/cb?token=${rawSecret}`)).not.toContain(rawSecret);
  });

  it('8. Platform capabilities resolve cleanly on Windows, macOS, and Linux or return an explicit diagnostic.', async () => {
    const { rt } = makeTempRepo();
    const doc = await runDoctorCheck(rt.getScope(), { fetchFn: async () => new Response('{}', { status: 404 }) });
    expect(['dpapi', 'keychain', 'libsecret', 'env-fallback']).toContain(doc.capabilities.secretBackend.backend);
  });

  it('9. Offline test runs forbid implicit live network calls by operating exclusively against mocks and loopback fixtures.', async () => {
    const { rt } = makeTempRepo();
    const rep = await rt.validateWorkspaceSecrets({
      runId: 'inv-offline',
      onlineValidate: false,
      additionalSources: [{ location: 'a.ts', content: ('gh' + 'p_1234567890abcdef123456') }],
    });
    expect(rep.unverifiableCount).toBe(1);
    expect(rep.liveCount).toBe(0);
  });

  it('10. Re-running generation and migrations with identical inputs acts as an idempotent no-op.', () => {
    const { dir, rt } = makeTempRepo();
    expect(rt.getScope().schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
    migrateWorkspaceConfig(dir);
    const secondMig = migrateWorkspaceConfig(dir);
    expect(secondMig.alreadyCurrent).toBe(true);
    expect(secondMig.migrated).toBe(false);

    rt.addFinding({
      id: 'f-idemp',
      severity: 'LOW',
      title: 'Idempotent reg',
      target: 'http://127.0.0.1/health',
      pocCommand: 'curl http://127.0.0.1/health',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1/health',
        expectVulnerable: { status: 500 },
        expectPatched: { status: 200 },
      },
    });
    const first = rt.generateRegressionForFinding({ findingId: 'f-idemp' });
    const second = rt.generateRegressionForFinding({ findingId: 'f-idemp' });
    expect(first.action).toBe('created');
    expect(second.action).toBe('unchanged');
  });
});
