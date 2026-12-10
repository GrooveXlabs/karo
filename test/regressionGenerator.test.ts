import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);
import { detectRepositoryTestStack } from '@core/regression/regressionGenerator';
import { KaroError } from '@errors/codes';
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
  it('detects vitest, jest, and node:test stacks cleanly across dependencies and corrupt package.json', () => {
    const nodeRepo = makeRepo('node-test');
    const vitestRepo = makeRepo('vitest');
    const jestRepo = makeRepo('jest');

    expect(detectRepositoryTestStack(nodeRepo.dir)).toEqual({ stack: 'node-test', ext: 'mjs' });
    expect(detectRepositoryTestStack(vitestRepo.dir)).toEqual({ stack: 'vitest', ext: 'ts' });
    expect(detectRepositoryTestStack(jestRepo.dir)).toEqual({ stack: 'jest', ext: 'ts' });

    // dependencies (not devDependencies), empty package.json, and corrupt JSON fallback
    const depVitestDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-reg-depv-'));
    tempDirs.push(depVitestDir);
    fs.writeFileSync(path.join(depVitestDir, 'package.json'), JSON.stringify({ dependencies: { vitest: '^2.0.0' } }), 'utf8');
    expect(detectRepositoryTestStack(depVitestDir)).toEqual({ stack: 'vitest', ext: 'ts' });

    const depNoneDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-reg-depn-'));
    tempDirs.push(depNoneDir);
    fs.writeFileSync(path.join(depNoneDir, 'package.json'), JSON.stringify({ name: 'plain-app' }), 'utf8');
    expect(detectRepositoryTestStack(depNoneDir)).toEqual({ stack: 'node-test', ext: 'mjs' });

    const badPkgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-reg-badp-'));
    tempDirs.push(badPkgDir);
    fs.writeFileSync(path.join(badPkgDir, 'package.json'), '{not-valid-json', 'utf8');
    expect(detectRepositoryTestStack(badPkgDir)).toEqual({ stack: 'node-test', ext: 'mjs' });
  });

  it('rejects unverified findings and tampered audit ledgers before generating regression files', () => {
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

    try {
      rt.generateRegressionForFinding({ findingId: 'f-open' });
      throw new Error('expected unverified error');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_REGRESSION_UNVERIFIED');
      expect(k.errorClass).toBe('config');
      expect(k.what).toContain('f-open');
      expect(k.why).toContain("status is 'open'");
      expect(k.fix).toContain('karo verify f-open --confirm');
    }

    // Tampered audit ledger fails closed with KARO_INTERNAL_LEDGER_INVALID
    rt.addFinding({
      id: 'f-verified-tamper',
      severity: 'HIGH',
      title: 'Tamper check',
      target: 'http://127.0.0.1:9000/x',
      pocCommand: 'curl http://127.0.0.1:9000/x',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1:9000/x',
        expectVulnerable: { status: 200 },
        expectPatched: { status: 403 },
      },
    });
    fs.writeFileSync(rt.getLedger().getPath(), '{"broken":true}\n', 'utf8');
    try {
      rt.generateRegressionForFinding({ findingId: 'f-verified-tamper' });
      throw new Error('expected invalid ledger');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_INTERNAL_LEDGER_INVALID');
      expect(k.errorClass).toBe('internal');
      expect(k.what).toContain('integrity verification');
      expect(k.why.length).toBeGreaterThan(0);
      expect(k.fix).toContain('audit ledger');
    }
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
      expect(rec.reason).toBe('Generated new hermetic regression test file.');
      expect(content).toMatch(/^\/\/ karo:generated v1 finding=f-idor-reg fingerprint=[0-9a-f]{64} sha256=[0-9a-f]{64} ledger=[0-9a-f]{64}/);
      expect(content).toContain("import assert from 'node:assert/strict';\nimport { describe, it } from 'node:test';");
      expect(content).toContain("process.env['KARO_FIXTURE_AUTH_TOKEN']");
      expect(content).toContain('const TIMEOUT_MS = 10000;');
      expect(content).toContain('const REPEATS = 1;');
      expect(content).toContain('describe("karo regression: f-idor-reg IDOR Regression Test", () => {');
      expect(content).toContain('  it("keeps f-idor-reg remediated (/api/orders/102)", { timeout: TIMEOUT_MS }, async (ctx) => {');
      expect(content).toContain("const strictMode = process.env['KARO_REGRESSION_STRICT'] === '1';");
      expect(content).toContain("if (strictMode) throw new Error('KARO_TARGET_URL is required in strict mode');");
      expect(content).toContain('const headers = new Headers({"x-user-id":"1"});');
      expect(content).toContain("headers.set('authorization', `Bearer ${secretToken}`);");
      expect(content).toContain('method: "GET",');
      expect(content).toContain('body: undefined,');
      expect(content).toContain('assert.ok([403].includes(res.status));');
      expect(content).toContain('assert.ok(!bodyText.includes("bob-confidential-idor-secret"));');
      expect(content).toContain('\n  });\n});\n');

      // Audit ledger entry uses relative forward-slash path
      const ledgerRaw = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
      expect(ledgerRaw).toContain('karo/regression/f-idor-reg-idor-regression-test.test.mjs');
      expect(ledgerRaw).toContain('Created permanent regression test for verified finding f-idor-reg.');

      // Executes generated test against patched + unpatched servers; strict-missing URL fails, skip cleanly without baseUrl
      await execFileAsync(process.execPath, ['--test', rec.filePath], {
        env: { ...process.env, KARO_TARGET_URL: patched.url, KARO_FIXTURE_AUTH_TOKEN: 'secret-runtime-val' },
        timeout: 10_000,
      });

      // Strictly empty baseUrl skips cleanly when strict=0, fails when strict=1
      const noDefault = rt.addFinding({
        id: 'f-nodef',
        severity: 'LOW',
        title: 'Skip contract',
        target: `${patched.url}/health`,
        pocCommand: `curl ${patched.url}/health`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'POST',
          url: `${patched.url}/api/orders/102`,
          body: '{"note":"hi"}',
          expectVulnerable: { status: 200 },
          expectPatched: { bodyIncludes: 'bob' },
        },
      });
      const skipRec = rt.generateRegressionForFinding({ findingId: noDefault.id, defaultBaseUrl: '', repeatCount: 2 });
      const skipCode = fs.readFileSync(skipRec.filePath, 'utf8');
      expect(skipCode).toContain('const REPEATS = 2;');
      expect(skipCode).toContain('const secretToken = undefined;');
      expect(skipCode).toContain('body: "{\\"note\\":\\"hi\\"}",');
      expect(skipCode).toContain('void res.status;');
      expect(skipCode).toContain('assert.ok(bodyText.includes("bob"));');
      await execFileAsync(process.execPath, ['--test', skipRec.filePath], {
        env: { ...process.env, KARO_TARGET_URL: '' },
        timeout: 10_000,
      });
      let strictExit = 0;
      try {
        await execFileAsync(process.execPath, ['--test', skipRec.filePath], {
          env: { ...process.env, KARO_TARGET_URL: '', KARO_REGRESSION_STRICT: '1' },
          timeout: 10_000,
        });
      } catch (err) {
        strictExit = typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1;
      }
      expect(strictExit).not.toBe(0);

      // HEAD method omits body even if provided; empty-alnum slug falls back to 'finding'
      const headFinding = rt.addFinding({
        id: 'f-head',
        severity: 'LOW',
        title: 'Head Test   ',
        target: `${patched.url}/health`,
        pocCommand: `curl -I ${patched.url}/health`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'HEAD',
          url: `${patched.url}/health`,
          body: 'ignored',
          expectVulnerable: { status: 500 },
          expectPatched: { status: [200, 204] },
        },
      });
      const headRec = rt.generateRegressionForFinding({ findingId: headFinding.id });
      expect(path.basename(headRec.filePath)).toBe('f-head-head-test.test.mjs');
      expect(fs.readFileSync(headRec.filePath, 'utf8')).toContain('body: undefined,');
      expect(fs.readFileSync(headRec.filePath, 'utf8')).toContain('assert.ok([200,204].includes(res.status));');

      const emptySlugFinding = rt.addFinding({
        id: '---',
        severity: 'LOW',
        title: '!!!',
        target: `${patched.url}/health`,
        pocCommand: `curl ${patched.url}/health`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: `${patched.url}/health`,
          expectVulnerable: { status: 500 },
          expectPatched: { status: 200 },
        },
      });
      const emptySlugRec = rt.generateRegressionForFinding({ findingId: emptySlugFinding.id });
      expect(path.basename(emptySlugRec.filePath)).toBe('finding.test.mjs');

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
      expect(second.reason).toBe('Generated regression test is already up to date.');
    } finally {
      await unpatched.close();
      await patched.close();
    }
  });

  it('protects human-edited files unless --force and marks karo:superseded when finding fingerprint changes', async () => {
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
    const vitestCode = fs.readFileSync(created.filePath, 'utf8');
    expect(vitestCode).toContain("import { describe, expect, it } from 'vitest';");
    expect(vitestCode).toContain('  it("keeps f-human-guard remediated (/api/greet?name=%3Cscript%3E)", async (ctx) => {');
    expect(vitestCode).toContain('  }, TIMEOUT_MS);');
    expect(vitestCode).toContain('expect([200]).toContain(res.status);');
    expect(vitestCode).toContain('expect(bodyText).not.toContain("<script>");');

    // Also test vitest bodyIncludes branch
    const vitestIncl = rt.addFinding({
      id: 'f-vitest-incl',
      severity: 'LOW',
      title: 'Body includes vitest',
      target: 'http://127.0.0.1:9000/ok',
      pocCommand: 'curl http://127.0.0.1:9000/ok',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: {
        kind: 'http_poc',
        method: 'GET',
        url: 'http://127.0.0.1:9000/ok',
        expectVulnerable: { status: 500 },
        expectPatched: { bodyIncludes: 'safe-ok' },
      },
    });
    const inclRec = rt.generateRegressionForFinding({ findingId: vitestIncl.id });
    expect(fs.readFileSync(inclRec.filePath, 'utf8')).toContain('expect(bodyText).toContain("safe-ok");');

    // Human edits body -> subsequent regeneration blocks without --force
    fs.appendFileSync(created.filePath, '\n// human customization\n', 'utf8');
    const blocked = rt.generateRegressionForFinding({ findingId: finding.id });
    expect(blocked.action).toBe('blocked_human_edit');
    expect(blocked.reason).toContain('pass --force');

    // --force overwrites and updates content cleanly
    const forced = rt.generateRegressionForFinding({ findingId: finding.id, force: true });
    expect(forced.action).toBe('updated');
    expect(forced.reason).toBe('Updated generated regression test cleanly.');

    // Header-only matching marker with empty body triggers human edit block without --force (different sha256)
    const headerOnly = created.filePath;
    const oldFirstLine = fs.readFileSync(headerOnly, 'utf8').split('\n')[0]!;
    fs.writeFileSync(headerOnly, oldFirstLine, 'utf8');
    expect(rt.generateRegressionForFinding({ findingId: finding.id }).action).toBe('blocked_human_edit');
    expect(rt.generateRegressionForFinding({ findingId: finding.id, force: true }).action).toBe('updated');

    // Updating pocSpec changes fingerprint -> marks old file karo:superseded and emits new versioned file
    const allFindings = rt.getFindings();
    allFindings.find((f) => f.id === finding.id)!.pocSpec = {
      kind: 'http_poc',
      method: 'GET',
      url: 'http://127.0.0.1:9000/api/greet?name=%3Csvg%3E',
      expectVulnerable: { status: 200, bodyIncludes: '<svg>' },
      expectPatched: { status: 200, bodyExcludes: '<svg>' },
    };
    const superseded = rt.generateRegressionForFinding({ findingId: finding.id });
    expect(superseded.action).toBe('superseded');
    expect(superseded.supersededPath).toBe(created.filePath);
    expect(superseded.reason).toContain('karo:superseded');
    expect(path.basename(superseded.filePath)).toMatch(/^f-human-guard-xss-reflection-[0-9a-f]{8}\.test\.ts$/);
    expect(fs.readFileSync(created.filePath, 'utf8')).toContain('// karo:superseded');
    expect(fs.existsSync(superseded.filePath)).toBe(true);
    const supLedger = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
    expect(supLedger).toContain('regression.superseded');
    expect(supLedger).toContain(`karo/regression/${path.basename(superseded.filePath)}`);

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
    // Unmarked file must never be overwritten even with force
    const unmarkedBlocked = rt.generateRegressionForFinding({ findingId: 'unmarked', force: true });
    expect(unmarkedBlocked.action).toBe('blocked_human_edit');
    expect(unmarkedBlocked.reason).toContain('no karo:generated ownership marker');
    expect(fs.readFileSync(unmarkedPath, 'utf8')).toBe('// user hand-authored test\n');
    expect(rt.getLedger().verify().valid).toBe(true);

    // worktree_command regression generation (vitest + executable node:test pass/fail) & missing pocSpec error contract
    rt.addFinding({
      id: 'f-cmd-reg',
      severity: 'MED',
      title: 'Command regression',
      target: 'workspace://cmd',
      pocCommand: 'node -v',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: { kind: 'worktree_command', command: 'node --version', expectPatchedExit: 0 },
    });
    const cmdRec = rt.generateRegressionForFinding({ findingId: 'f-cmd-reg' });
    expect(cmdRec.action).toBe('created');
    const vitestCmdBody = fs.readFileSync(cmdRec.filePath, 'utf8');
    expect(vitestCmdBody).toContain("import { execFileSync } from 'node:child_process';\nimport { describe, expect, it } from 'vitest';");
    expect(vitestCmdBody).toContain('expect(exitCode).toBe(0);');
    expect(vitestCmdBody).toContain('  it("passes verified command check for f-cmd-reg", () => {');
    expect(vitestCmdBody).toContain('  }, TIMEOUT_MS);');

    const { rt: nodeCmdRt } = makeRepo('node-test');
    nodeCmdRt.addFinding({
      id: 'f-node-cmd-ok',
      severity: 'MED',
      title: 'Node command regression',
      target: 'workspace://cmd',
      pocCommand: 'node -v',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: { kind: 'worktree_command', command: `${process.execPath} --version`, expectPatchedExit: 0 },
    });
    const nodeCmdRec = nodeCmdRt.generateRegressionForFinding({ findingId: 'f-node-cmd-ok' });
    const nodeCmdBody = fs.readFileSync(nodeCmdRec.filePath, 'utf8');
    expect(nodeCmdBody).toContain("import assert from 'node:assert/strict';");
    expect(nodeCmdBody).toContain('assert.equal(exitCode, 0);');
    expect(nodeCmdBody).toContain('  it("passes verified command check for f-node-cmd-ok", { timeout: TIMEOUT_MS }, () => {');
    await execFileAsync(process.execPath, ['--test', nodeCmdRec.filePath], { timeout: 10_000 });

    nodeCmdRt.addFinding({
      id: 'f-node-cmd-fail',
      severity: 'MED',
      title: 'Node command fail regression',
      target: 'workspace://cmd',
      pocCommand: 'node -e process.exit(2)',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
      pocSpec: { kind: 'worktree_command', command: `${process.execPath} -e process.exit(2)`, expectPatchedExit: 0 },
    });
    const nodeCmdFailRec = nodeCmdRt.generateRegressionForFinding({ findingId: 'f-node-cmd-fail' });
    let cmdFailExit = 0;
    try {
      await execFileAsync(process.execPath, ['--test', nodeCmdFailRec.filePath], { timeout: 10_000 });
    } catch (err) {
      cmdFailExit = typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : 1;
    }
    expect(cmdFailExit).not.toBe(0);

    rt.addFinding({
      id: 'f-no-poc',
      severity: 'LOW',
      title: 'No pocSpec',
      target: 'workspace://nopoc',
      pocCommand: 'echo hi',
      pocVerified: true,
      testStatus: 'passed',
      verificationStatus: 'verified',
      verificationHistory: [],
    });
    try {
      rt.generateRegressionForFinding({ findingId: 'f-no-poc' });
      throw new Error('expected missing pocSpec');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_CONFIG_MISSING_POC_SPEC');
      expect(k.errorClass).toBe('config');
      expect(k.why).toContain('http_poc or worktree_command');
      expect(k.fix).toContain('pocSpec');
    }
  });
});
