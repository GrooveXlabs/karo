import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { createEvidenceBundle, verifyEvidenceBundle } from '@core/evidence/evidenceBundle';
import { KaroRuntime } from '@core/karoRuntime';
import { SarifLogSchema } from '@core/config/schemaContracts';
import { KaroError, EXIT_CODES } from '@errors/codes';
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
    const fHigh = rt.addFinding({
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
    const fCrit = rt.addFinding({
      id: 'a-sarif-crit',
      severity: 'CRIT',
      title: '--RCE   !!--  ',
      description: 'Remote execution details',
      target: 'https://127.0.0.1/api/exec',
      pocCommand: 'curl -X POST https://127.0.0.1/api/exec',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
    });
    const fMed = rt.addFinding({
      id: 'f-sarif-2',
      severity: 'MED',
      title: 'Missing HSTS header',
      target: 'https://127.0.0.1/login',
      pocCommand: 'curl -I https://127.0.0.1/login',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'patched',
      verificationHistory: [],
    });
    rt.addFinding({
      id: 'f-sarif-3',
      severity: 'LOW',
      title: '!!!',
      target: '   ',
      pocCommand: 'curl -I https://127.0.0.1/',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
    });

    // Empty baseline -> all results baselineState === 'new'; severity mismatch triggers 'updated'
    const noBaseline = rt.exportSarif({ baselineFindings: [] });
    expect(noBaseline.runs[0]?.results.every((r) => r.baselineState === 'new')).toBe(true);

    const baselineModified = { ...fMed, verificationStatus: 'open' as const };
    const baselineCritSeverityDiff = { ...fCrit, severity: 'HIGH' as const };
    const sarif = rt.exportSarif({ baselineFindings: [fHigh, baselineModified, baselineCritSeverityDiff] });
    SarifLogSchema.parse(sarif);
    const sarifText = JSON.stringify(sarif);
    expect(sarifText).not.toContain(rawSecret);

    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('Karo');
    // Results sorted deterministically by finding id (a-sarif-crit before f-sarif-*)
    expect(run.results.map((r) => r.properties?.karoFindingId)).toEqual(['a-sarif-crit', 'f-sarif-1', 'f-sarif-2', 'f-sarif-3']);
    // Rules sorted deterministically by id with exact slugging, description, helpUri, and lowercase tags
    expect(run.tool.driver.rules?.map((r) => r.id)).toEqual(['karo-finding', 'karo-missing-hsts-hea', 'karo-rce', 'karo-sql-injection-in']);
    const rceRule = run.tool.driver.rules?.find((r) => r.id === 'karo-rce');
    expect(rceRule?.shortDescription?.text).toBe('Remote execution details');
    expect(rceRule?.helpUri).toBe('https://github.com/GrooveXlabs/karo/blob/main/docs/rules/karo-rce.md');
    expect(rceRule?.properties?.tags).toEqual(['security', 'karo', 'crit']);
    expect(run.tool.driver.rules?.find((r) => r.id === 'karo-finding')).toBeTruthy();

    expect(run.results).toHaveLength(4);
    const resCrit = run.results.find((r) => r.properties?.karoFindingId === 'a-sarif-crit')!;
    expect(resCrit.level).toBe('error');
    expect(resCrit.baselineState).toBe('updated');
    expect(resCrit.message.text).toContain('[status=verified]');
    expect(resCrit.properties?.verificationStatus).toBe('verified');
    expect(resCrit.locations?.[0]?.physicalLocation.region?.startLine).toBe(1);
    expect(resCrit.codeFlows?.[0]?.threadFlows[0]?.locations[0]?.location.message?.text).toContain('PoC vector: curl -X POST');
    expect(resCrit.codeFlows?.[0]?.threadFlows[0]?.locations[0]?.location.physicalLocation.region?.startLine).toBe(1);
    expect(resCrit.partialFingerprints?.primaryLocationLineHash).toMatch(/^[0-9a-f]{16}$/);

    const resHigh = run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-1')!;
    expect(resHigh.level).toBe('error');
    expect(resHigh.baselineState).toBe('unchanged');
    expect(resHigh.partialFingerprints?.primaryLocationLineHash).not.toBe(resCrit.partialFingerprints?.primaryLocationLineHash);
    expect(run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-2')?.level).toBe('warning');
    expect(run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-2')?.baselineState).toBe('updated');
    expect(run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-3')?.level).toBe('note');
    expect(run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-3')?.baselineState).toBe('new');
    expect(run.results.find((r) => r.properties?.karoFindingId === 'f-sarif-3')?.locations?.[0]?.physicalLocation.artifactLocation.uri).toBe('workspace://unknown');

    // Import into a second fresh workspace, plus standalone 3rd-party SARIF levels & duplicate deduction & invalid error contract
    const { rt: secondRt } = makeRepo();
    const imported = secondRt.importSarif(sarif);
    expect(imported).toHaveLength(4);
    expect(imported.find((i) => i.id === 'f-sarif-1')?.verificationStatus).toBe('open');
    expect(imported.find((i) => i.id === 'f-sarif-2')?.severity).toBe('MED');
    expect(imported.find((i) => i.id === 'f-sarif-3')?.severity).toBe('LOW');

    const longMessage = 'X'.repeat(240);
    const externalSarif = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'ExternalScanner' } },
          results: [
            { ruleId: 'EXT-NONE', level: 'none', message: { text: 'Info observation sk-test-secret123456' } },
            { ruleId: 'EXT-NONE', level: 'none', message: { text: 'Info observation sk-test-secret123456' } },
            { ruleId: 'EXT-ERR', level: 'error', message: { text: longMessage }, locations: [{ physicalLocation: { artifactLocation: { uri: 'src/auth.ts' } } }] },
          ],
        },
      ],
    };
    const extImported = secondRt.importSarif(externalSarif);
    expect(extImported).toHaveLength(2);
    expect(extImported[0]?.id).toMatch(/^sarif-[0-9a-f]{12}$/);
    expect(extImported[1]?.id).toMatch(/^sarif-[0-9a-f]{12}$/);
    expect(extImported[1]?.id).not.toBe(extImported[0]?.id);
    expect(extImported[0]?.severity).toBe('INFO');
    expect(extImported[0]?.target).toBe('workspace://sarif');
    expect(extImported[0]?.title).not.toContain('sk-test-secret123456');
    expect(extImported[1]?.severity).toBe('HIGH');
    expect(extImported[1]?.title.length).toBe(200);
    expect(extImported[1]?.description).toContain('Imported from SARIF (ExternalScanner / EXT-ERR):');
    expect(extImported[1]?.pocVerified).toBe(false);
    expect(extImported[1]?.pocCommand).toBe(`karo explain ${extImported[1]?.id}`);

    try {
      secondRt.importSarif('not-an-object');
      throw new Error('expected invalid root SARIF');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_INVALID_SARIF');
      expect(k.errorClass).toBe('config');
      expect(k.why).toContain('root:');
      expect(k.fix).toContain('schemas/karo-sarif-2.1.0.schema.json');
    }
    try {
      secondRt.importSarif({ version: '1.0', extraInvalid: true });
      throw new Error('expected invalid object SARIF');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_INVALID_SARIF');
      expect(k.why).toContain('; ');
    }
  });

  it('enforces single centralized exit codes 0, 1, 3, 4, 5 cleanly in evaluateGate', () => {
    const { rt } = makeRepo();
    const cleanInitial = rt.evaluateGate();
    expect(cleanInitial.passed).toBe(true);
    expect(cleanInitial.exitCode).toBe(EXIT_CODES.CLEAN);
    expect(cleanInitial.statusLabel).toBe('clean');
    expect(cleanInitial.reasons).toEqual([]);
    expect(cleanInitial.reason.length).toBeGreaterThan(0);
    expect(cleanInitial.counts.totalFindings).toBe(0);

    // Verified findings matching failOn must NOT trigger threshold failure
    rt.addFinding({
      id: 'f-high-verified',
      severity: 'HIGH',
      title: 'Verified High Issue',
      target: 'http://127.0.0.1/api/orders/101',
      pocCommand: 'curl http://127.0.0.1/api/orders/101',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
    });
    expect(rt.evaluateGate({ requireVerified: true }).exitCode).toBe(EXIT_CODES.CLEAN);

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

    const critOnly = rt.evaluateGate({ failOn: ['CRIT'] });
    expect(critOnly.exitCode).toBe(EXIT_CODES.CLEAN);
    // strictCoverageGap=false ignores changedScan.coverageGap
    const nonStrictGap = rt.evaluateGate({
      failOn: ['CRIT'],
      strictCoverageGap: false,
      changedScan: {
        schemaVersion: 2, runId: 'c0', status: 'coverage_gap', exitCode: 1, baseRef: 'main',
        changedFiles: [], ignoredFiles: [], importers: [], affectedEndpoints: [], targetedTests: [],
        uncoveredSourceFiles: ['src/orphan.ts'], truncated: false, coverageGap: true,
        impactMeta: { baseRef: 'main', changedFiles: [], affectedEndpoints: [], targetedTests: [], importerCount: 0, truncated: false, scannedAt: new Date().toISOString() },
        scannedAt: new Date().toISOString(),
      },
    });
    expect(nonStrictGap.exitCode).toBe(EXIT_CODES.CLEAN);

    const critStrict = rt.evaluateGate({ failOn: ['CRIT'], requireVerified: true });
    expect(critStrict.exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);
    expect(critStrict.reasons.some((r) => r.includes('requireVerified=true'))).toBe(true);

    const overHigh = rt.evaluateGate({ failOn: ['CRIT', 'HIGH'] });
    expect(overHigh.passed).toBe(false);
    expect(overHigh.exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);
    expect(overHigh.statusLabel).toBe('over_threshold');
    expect(overHigh.counts.openOrPartialMatching).toBe(1);
    expect(overHigh.reasons.length).toBe(1);

    // Live secrets & strict coverage gap thresholds individually and combined -> Exit 1
    const liveOnly = rt.evaluateGate({
      failOn: ['CRIT'],
      maxLiveSecrets: 0,
      secretReports: [{ schemaVersion: 2, runId: 's0', totalCandidates: 1, dedupedCount: 1, liveCount: 1, deadCount: 0, unverifiableCount: 0, rateLimitedCount: 0, items: [], executedAt: new Date().toISOString() }],
    });
    expect(liveOnly.exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);

    const gapOnly = rt.evaluateGate({
      failOn: ['CRIT'],
      strictCoverageGap: true,
      changedScan: {
        schemaVersion: 2, runId: 'c2', status: 'coverage_gap', exitCode: 1, baseRef: 'main',
        changedFiles: [], ignoredFiles: [], importers: [], affectedEndpoints: [], targetedTests: [],
        uncoveredSourceFiles: ['src/orphan.ts'], truncated: false, coverageGap: true,
        impactMeta: { baseRef: 'main', changedFiles: [], affectedEndpoints: [], targetedTests: [], importerCount: 0, truncated: false, scannedAt: new Date().toISOString() },
        scannedAt: new Date().toISOString(),
      },
    });
    expect(gapOnly.exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);

    const secretGate = rt.evaluateGate({
      failOn: ['CRIT'],
      maxLiveSecrets: 0,
      secretReports: [{ schemaVersion: 2, runId: 's1', totalCandidates: 1, dedupedCount: 1, liveCount: 1, deadCount: 0, unverifiableCount: 0, rateLimitedCount: 0, items: [], executedAt: new Date().toISOString() }],
      strictCoverageGap: true,
      changedScan: {
        schemaVersion: 2, runId: 'c1', status: 'coverage_gap', exitCode: 1, baseRef: 'main',
        changedFiles: [], ignoredFiles: [], importers: [], affectedEndpoints: [], targetedTests: [],
        uncoveredSourceFiles: ['src/orphan.ts'], truncated: false, coverageGap: true,
        impactMeta: { baseRef: 'main', changedFiles: [], affectedEndpoints: [], targetedTests: [], importerCount: 0, truncated: false, scannedAt: new Date().toISOString() },
        scannedAt: new Date().toISOString(),
      },
    });
    expect(secretGate.exitCode).toBe(EXIT_CODES.OVER_THRESHOLD);
    expect(secretGate.counts.liveSecrets).toBe(1);
    expect(secretGate.reasons.length).toBe(2);
    expect(secretGate.reason).toContain('live validated');
    expect(secretGate.reason).toContain('coverage gap');
    expect(secretGate.reason).toContain('. ');

    // Bypass survival -> Exit 3
    const bypassGate = rt.evaluateGate({
      maxBypassSurviving: 0,
      bypassReports: [{
        schemaVersion: 2, runId: 'b1', findingId: 'f1', dryRun: false, maxVariants: 5,
        truncated: false, timedOut: false, survivesCount: 2, coveredCount: 0, inconclusiveCount: 0,
        differentServiceCount: 0, outOfScopeCount: 0, verdict: 'partial', variants: [], skipped: [],
        executedAt: new Date().toISOString(),
      }],
    });
    expect(bypassGate.exitCode).toBe(EXIT_CODES.VERIFICATION_REGRESSION);
    expect(bypassGate.statusLabel).toBe('regression');
    expect(bypassGate.counts.bypassSurviving).toBe(2);
    expect(bypassGate.reasons.some((r) => r.includes('bypass variant'))).toBe(true);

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
    const regGate = rt.evaluateGate();
    expect(regGate.exitCode).toBe(EXIT_CODES.VERIFICATION_REGRESSION);
    expect(regGate.counts.regressionFindings).toBe(1);
    expect(regGate.reasons[0]).toContain('regression');

    // Scope violation -> Exit 4 (precedes regression)
    const scopeGate = rt.evaluateGate({ scopeViolationsCount: 2 });
    expect(scopeGate.passed).toBe(false);
    expect(scopeGate.exitCode).toBe(EXIT_CODES.SCOPE_VIOLATION);
    expect(scopeGate.statusLabel).toBe('scope_violation');
    expect(scopeGate.counts.scopeViolations).toBe(2);
    expect(scopeGate.reasons[0]).toContain('exit code 4');

    // Kill switch / cancelled -> Exit 5 (highest precedence)
    const cancelGate = rt.evaluateGate({ scopeViolationsCount: 1, cancelled: true });
    expect(cancelGate.passed).toBe(false);
    expect(cancelGate.exitCode).toBe(EXIT_CODES.CANCELLED);
    expect(cancelGate.statusLabel).toBe('cancelled');
    expect(cancelGate.reasons[0]).toContain('exit code 5');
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

      const manifestBytes = fs.readFileSync(path.join(bundle.dir, 'manifest.json'));
      const manifest = JSON.parse(manifestBytes.toString('utf8')) as {
        files: Array<{ path: string; kind: string }>;
        signing: { hybridPqc: { algorithm: string; publicKeySpki: string } };
      };
      expect(manifest.files.some((f) => f.path === 'bypass/bundle-bypass-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'cache/bundle-cache-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'secrets/bundle-secrets-1.json')).toBe(true);
      expect(manifest.files.some((f) => f.path === 'impact/bundle-impact-1.json')).toBe(true);

      // Independent ML-DSA-65 verification directly via Node OpenSSL 3.5 crypto without calling Karo verifier
      const pqcPubObj = crypto.createPublicKey({
        key: Buffer.from(manifest.signing.hybridPqc.publicKeySpki, 'base64'),
        format: 'der',
        type: 'spki',
      });
      const pqcSigBytes = Buffer.from(fs.readFileSync(path.join(bundle.dir, 'manifest.pqc.sig'), 'utf8').trim(), 'base64');
      const signedPayload = Buffer.concat([Buffer.from('KARO-EVIDENCE-V2\n', 'utf8'), manifestBytes]);
      expect(crypto.verify(null, signedPayload, pqcPubObj, pqcSigBytes)).toBe(true);
    } finally {
      await srv.close();
    }
  });
});
