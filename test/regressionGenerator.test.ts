import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);
import { detectRepositoryTestStack } from '@core/regression/regressionGenerator';
import { KaroRuntime } from '@core/karoRuntime';
import { startFixtureServer } from './fixtures/vuln-app/server';

const tempDirs: string[] = [];

function makeRepo(stack: 'node-test' | 'vitest' | 'jest' = 'node-test'): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-reg-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  if (stack !== 'node-test') {
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'sample', devDependencies: { [stack]: '^1.0.0' } }),
      'utf8'
    );
  }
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

describe('§12 permanent regression test generator', () => {
  it('detects vitest, jest, and node:test stacks cleanly', () => {
    const nodeRepo = makeRepo('node-test');
    const vitestRepo = makeRepo('vitest');
    const jestRepo = makeRepo('jest');

    expect(detectRepositoryTestStack(nodeRepo.dir)).toEqual({ stack: 'node-test', ext: 'mjs' });
    expect(detectRepositoryTestStack(vitestRepo.dir)).toEqual({ stack: 'vitest', ext: 'ts' });
    expect(detectRepositoryTestStack(jestRepo.dir)).toEqual({ stack: 'jest', ext: 'ts' });
  });

  it('rejects unverified findings before generating regression files', () => {
    const { rt } = makeRepo('node-test');
    rt.addFinding({
      id: 'f-open',
      severity: 'HIGH',
      title: 'Still open finding',
      target: 'http://127.0.0.1:9000/api/orders/102',
      pocCommand: 'curl http://127.0.0.1:9000/api/orders/102',
      pocVerified: false,
      testStatus: 'pending',
      verificationStatus: 'open',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1:9000/api/orders/102',
        expectVulnerable: { status: 200 },
        expectPatched: { status: 403 },
      },
    });

    expect(() => rt.generateRegressionForFinding({ findingId: 'f-open' })).toThrow(/unverified/i);
  });

  it('emits hermetic test without hardcoded secrets that FAILS unpatched and PASSES patched on vuln-app', async () => {
    const unpatched = await startFixtureServer({ patches: { idor: false } });
    const patched = await startFixtureServer({ patches: { idor: true, bypass: true } });
    try {
      const { rt } = makeRepo('node-test');
      rt.addFinding({
        id: 'f-idor-reg',
        severity: 'HIGH',
        title: 'IDOR Regression Test',
        target: `${patched.url}/api/orders/102`,
        pocCommand: `curl ${patched.url}/api/orders/102`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: `${patched.url}/api/orders/102`,
          headers: { 'x-user-id': '1' },
          expectVulnerable: { status: 200, bodyIncludes: 'bob-confidential-idor-secret' },
          expectPatched: { status: 403, bodyExcludes: 'bob-confidential-idor-secret' },
        },
      });

      const rec = rt.generateRegressionForFinding({
        findingId: 'f-idor-reg',
        secretRefEnvVar: 'KARO_FIXTURE_AUTH_TOKEN',
      });
      expect(rec.action).toBe('created');
      const content = fs.readFileSync(rec.filePath, 'utf8');
      expect(content).toMatch(/^\/\/ karo:generated v1 finding=f-idor-reg fingerprint=[0-9a-f]{64} sha256=[0-9a-f]{64} ledger=[0-9a-f]{64}/);
      expect(content).toContain("process.env['KARO_FIXTURE_AUTH_TOKEN']");
      expect(content).toContain('TIMEOUT_MS = 10000');

      // Must PASS against patched vuln-app (async so parent HTTP fixture event loop stays responsive)
      await execFileAsync(process.execPath, ['--test', rec.filePath], {
        env: { ...process.env, KARO_TARGET_URL: patched.url, KARO_FIXTURE_AUTH_TOKEN: 'secret-runtime-val' },
        timeout: 10_000,
      });

      // Must FAIL against unpatched vuln-app (reintroduced bug caught!)
      let unpatchedExit = 0;
      try {
        await execFileAsync(process.execPath, ['--test', rec.filePath], {
          env: { ...process.env, KARO_TARGET_URL: unpatched.url, KARO_FIXTURE_AUTH_TOKEN: 'secret-runtime-val' },
          timeout: 10_000,
        });
      } catch (err) {
        unpatchedExit = typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1;
      }
      expect(unpatchedExit).not.toBe(0);

      // Idempotent second call -> unchanged
      const second = rt.generateRegressionForFinding({
        findingId: 'f-idor-reg',
        secretRefEnvVar: 'KARO_FIXTURE_AUTH_TOKEN',
      });
      expect(second.action).toBe('unchanged');
    } finally {
      await unpatched.close();
      await patched.close();
    }
  });

  it('protects human-edited files unless --force and marks karo:superseded when finding fingerprint changes', () => {
    const { dir, rt } = makeRepo('vitest');
    const finding = rt.addFinding({
      id: 'f-human-guard',
      severity: 'MED',
      title: 'XSS Reflection',
      target: 'http://127.0.0.1:9000/api/greet?name=<b>hi</b>',
      pocCommand: 'curl http://127.0.0.1:9000/api/greet',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1:9000/api/greet?name=%3Cscript%3E',
        expectVulnerable: { status: 200, bodyIncludes: '<script>' },
        expectPatched: { status: 200, bodyExcludes: '<script>' },
      },
    });

    const created = rt.generateRegressionForFinding({ findingId: finding.id });
    expect(created.action).toBe('created');
    expect(created.filePath.endsWith('.test.ts')).toBe(true);

    // Human edits body -> subsequent regeneration blocks without --force
    fs.appendFileSync(created.filePath, '\n// human customization\n', 'utf8');
    const blocked = rt.generateRegressionForFinding({ findingId: finding.id });
    expect(blocked.action).toBe('blocked_human_edit');

    // --force overwrites and updates content cleanly
    const forced = rt.generateRegressionForFinding({ findingId: finding.id, force: true });
    expect(forced.action).toBe('updated');

    // Updating pocSpec changes fingerprint -> marks old file karo:superseded and emits new versioned file
    const allFindings = rt.getFindings();
    allFindings[0]!.pocSpec = {
      kind: 'http_poc',
      method: 'GET',
      url: 'http://127.0.0.1:9000/api/greet?name=%3Csvg%3E',
      expectVulnerable: { status: 200, bodyIncludes: '<svg>' },
      expectPatched: { status: 200, bodyExcludes: '<svg>' },
    };
    const superseded = rt.generateRegressionForFinding({ findingId: finding.id });
    expect(superseded.action).toBe('superseded');
    expect(superseded.supersededPath).toBe(created.filePath);
    expect(fs.readFileSync(created.filePath, 'utf8')).toContain('// karo:superseded');
    expect(fs.existsSync(superseded.filePath)).toBe(true);

    // Unmarked file must never be overwritten even with force
    const unmarkedPath = path.join(dir, 'karo', 'regression', 'unmarked.test.ts');
    fs.writeFileSync(unmarkedPath, '// user hand-authored test\n', 'utf8');
    rt.addFinding({
      id: 'unmarked',
      severity: 'LOW',
      title: '',
      target: 'http://127.0.0.1:9000/health',
      pocCommand: 'curl http://127.0.0.1:9000/health',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1:9000/health',
        expectVulnerable: { status: 500 },
        expectPatched: { status: 200 },
      },
    });
    // slug for id 'unmarked' & title '' is 'unmarked'
    const unmarkedBlocked = rt.generateRegressionForFinding({ findingId: 'unmarked', force: true });
    expect(unmarkedBlocked.action).toBe('blocked_human_edit');
    expect(fs.readFileSync(unmarkedPath, 'utf8')).toBe('// user hand-authored test\n');
    expect(rt.getLedger().verify().valid).toBe(true);
  });
});
