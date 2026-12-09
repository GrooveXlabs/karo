import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import { KaroRuntime } from '@core/karoRuntime';
import { SarifLogSchema } from '@core/config/schemaContracts';
import { EXIT_CODES } from '@errors/codes';
import { startFixtureServer } from './fixtures/vuln-app/server';

const tempDirs: string[] = [];

function makeRepo(): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-sarif-gate-'));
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

describe('§13 SARIF 2.1.0 two-way interop, CI gate policy, and signed evidence bundle ledger coverage', () => {
  it('round-trips SARIF 2.1.0 with rules, helpUri, codeFlows, partialFingerprints, baselineState, and secret redaction', () => {
    const { rt } = makeRepo();
    const rawSecret = ('sk_' + 'test_karoFixtureSecret9999999');
    const baseFinding = rt.addFinding({
      id: 'f-sarif-1',
      severity: 'HIGH',
      title: 'SQL injection in catalog search',
      target: `https://127.0.0.1/api/search?token=${rawSecret}`,
      pocCommand: `curl https://127.0.0.1/api/search?q=x`,
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });

    const sarif = rt.exportSarif({ baselineFindings: [baseFinding] });
    SarifLogSchema.parse(sarif);
    const sarifText = JSON.stringify(sarif);
    expect(sarifText).not.toContain(rawSecret);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.rules?.[0]?.helpUri).toContain('docs/rules/');
    expect(run.results[0]?.codeFlows?.length).toBeGreaterThan(0);
    expect(run.results[0]?.partialFingerprints?.primaryLocationLineHash).toBeTruthy();
    expect(run.results[0]?.baselineState).toBe('unchanged');

    // Import into a second fresh workspace and confirm zero loss / schema validity
    const { rt: secondRt } = makeRepo();
    const imported = secondRt.importSarif(sarif);
    expect(imported).toHaveLength(1);
    expect(imported[0]?.id).toBe('f-sarif-1');
    expect(imported[0]?.verificationStatus).toBe('open');
  });

  it('enforces single centralized exit codes 0, 1, 3, 4, 5 cleanly in evaluateGate', () => {
    const { rt } = makeRepo();
    expect(rt.evaluateGate().exitCode).toBe(EXIT_CODES.CLEAN);

    rt.addFinding({
      id: 'f-high-open',
      severity: 'HIGH',
      title: 'Open High Issue',
      target: 'http://127.0.0.1/api/orders/102',
      pocCommand: 'curl http://127.0.0.1/api/orders/102',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });

    expect(rt.evaluateGate({ failOn: ['CRIT'] }).exitCode).toBe(EXIT_CODES.CLEAN);
    expect(rt.evaluateGate({ failOn: ['CRIT', 'HIGH'] }).exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);

    // Regression finding -> Exit 3
    rt.addFinding({
      id: 'f-reg',
      severity: 'MED',
      title: 'Regressed Patch',
      target: 'http://127.0.0.1/api/search',
      pocCommand: 'curl http://127.0.0.1/api/search',
      pocVerified: false,
      testStatus: 'failed',
      verificationStatus: 'regression',
      verificationHistory: [],
    });
    expect(rt.evaluateGate().exitCode).toBe(EXIT_CODES.VERIFICATION_REGRESSION);

    // Scope violation -> Exit 4 (precedes regression)
    expect(rt.evaluateGate({ scopeViolationsCount: 1 }).exitCode).toBe(EXIT_CODES.SCOPE_VIOLATION);

    // Kill switch / cancelled -> Exit 5 (highest precedence)
    expect(rt.evaluateGate({ scopeViolationsCount: 1, cancelled: true }).exitCode).toBe(EXIT_CODES.CANCELLED);
  });

  it('covers bypass, cache, secret, and impact artifacts in ledger-anchored signed evidence bundle', async () => {
    const srv = await startFixtureServer({ patches: { idor: true, bypass: false, cache: false } });
    try {
      const { dir, rt } = makeRepo();
      fs.writeFileSync(path.join(dir, 'app.ts'), 'export const a = 1;\n', 'utf8');
      execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });
      fs.writeFileSync(path.join(dir, 'app.ts'), 'export const a = 2;\n', 'utf8');
      execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['commit', '-m', 'edit'], { cwd: dir, stdio: 'ignore' });

      rt.addFinding({
        id: 'f-bundle-v2',
        severity: 'HIGH',
        title: 'Bypass + Secret finding',
        target: `${srv.url}/admin/users`,
        pocCommand: `curl ${srv.url}/admin/users`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
      });

      await rt.runFixBypass({
        runId: 'bundle-bypass-1',
        findingId: 'f-bundle-v2',
        vulnerableMatcher: { status: 200, bodyIncludes: 'alice@example.test' },
        coveredMatcher: { status: 403 },
      });
      await rt.runCacheProbeUrl({
        runId: 'bundle-cache-1',
        url: `${srv.url}/api/landing`,
      });
      await rt.validateWorkspaceSecrets({
        runId: 'bundle-secrets-1',
        onlineValidate: false,
        additionalSources: [{ location: 'src/env.ts', content: ('sk_' + 'test_karoFixture00000000000001') }],
      });
      rt.runChangedImpactScan({ runId: 'bundle-impact-1', baseRef: 'HEAD~1', includeWorkingTree: false });

      const bundle = await createEvidenceBundle(dir, {
        findings: rt.getFindings(),
        scope: rt.getScope(),
        worktrees: rt.getWorktrees(),
        ledgerPath: rt.getLedger().getPath(),
        toolVersion: '0.2.0',
      });

      const verified = await verifyEvidenceBundle(bundle.dir);
      expect(verified.valid).toBe(true);
      expect(verified.filesValid).toBe(true);
      expect(verified.auditValid).toBe(true);

      const manifest = JSON.parse(fs.readFileSync(path.join(bundle.dir, 'manifest.json'), 'utf8')) as {
        files: Array<{ path: string; kind: string }>;
      };
      expect(manifest.files.some((f) => f.path === 'bypass/bundle-bypass-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'cache/bundle-cache-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'secrets/bundle-secrets-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'impact/bundle-impact-1.json')).toBe(true);
    } finally {
      await srv.close();
    }
  });
});
