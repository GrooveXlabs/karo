import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { KaroRuntime } from '@core/karoRuntime';
import { startFixtureServer } from './fixtures/vuln-app/server';

const tempDirs: string[] = [];

function createTempRepo(opts: { allowPrivateNetwork?: boolean; extraFile?: { name: string; content: string } } = {}): {
  dir: string;
  rt: KaroRuntime;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-assert-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });
  fs.writeFileSync(
    path.join(dir, opts.extraFile?.name ?? 'check.mjs'),
    opts.extraFile?.content ?? "import fs from 'node:fs';\nprocess.exit(1);\n",
    'utf8'
  );
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'unpatched baseline'], { cwd: dir, stdio: 'ignore' });

  const rt = new KaroRuntime(dir);
  rt.updateScope({
    allowedTargets: ['127.0.0.1'],
    allowPrivateNetwork: opts.allowPrivateNetwork ?? true,
  });
  rt.getApprovalGate().setResponder(async () => ({ requestId: 'approve-all', approved: true }));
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

describe('§7 assertionEngine verification & anti-gaming guarantees', () => {
  it('runs exploit_fails 5/5 + negative_control + revert_confirm -> verified', async () => {
    const { rt } = createTempRepo({
      extraFile: {
        name: 'check.mjs',
        content: "import fs from 'node:fs';\nprocess.exit(fs.existsSync('PATCHED') ? 0 : 1);\n",
      },
    });
    const patchedSrv = await startFixtureServer({ patches: { idor: true, bypass: true } });
    const unpatchedSrv = await startFixtureServer({ patches: { idor: false } });
    try {
      const slug = 'idor-102';
      const wt = rt.getWorktrees().createFixWorktree(slug);
      fs.writeFileSync(path.join(wt.worktreePath, 'PATCHED'), 'true\n', 'utf8');
      rt.addFinding({
        id: 'f-idor-102',
        severity: 'HIGH',
        title: 'IDOR on order 102',
        target: `${patchedSrv.url}/api/orders/102`,
        pocCommand: `curl ${patchedSrv.url}/api/orders/102`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        worktreeSlug: slug,
        verificationHistory: [],
      });

      const { finding, suite } = await rt.verifyFindingAssertions({
        findingId: 'f-idor-102',
        accessMode: 'workspace',
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            method: 'GET',
            url: `${patchedSrv.url}/api/orders/102`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 403, bodyExcludes: 'bob-confidential-idor-secret' },
          },
          {
            kind: 'negative_control',
            required: true,
            method: 'GET',
            url: `${patchedSrv.url}/api/orders/101`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 200, bodyIncludes: 'alice-private-note' },
          },
          {
            kind: 'revert_confirm',
            required: true,
            method: 'GET',
            baselineUrl: `${unpatchedSrv.url}/api/orders/102`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 200, bodyIncludes: 'bob-confidential-idor-secret' },
          },
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node check.mjs',
            matcher: { exitCode: 0 },
          },
          {
            kind: 'coverage_delta',
            required: true,
            baselineCoveragePct: 80,
            currentCoveragePct: 82.5,
            matcher: { coverageDeltaMin: 0 },
          },
        ],
      });

      expect(suite.passed).toBe(true);
      expect(suite.statusBefore).toBe('patched');
      expect(suite.statusAfter).toBe('verified');
      expect(finding.verificationStatus).toBe('verified');
      expect(finding.pocVerified).toBe(true);
      expect(suite.records[0]?.repeatsPlanned).toBe(5);
      expect(suite.records[0]?.repeatsPassed).toBe(5);
      expect(suite.records[0]?.deterministic).toBe(true);
      expect(rt.getLedger().verify().valid).toBe(true);
    } finally {
      await patchedSrv.close();
      await unpatchedSrv.close();
    }
  });

  it('executes revert_confirm inside an isolated detached HEAD worktree', async () => {
    const { rt } = createTempRepo({
      extraFile: {
        name: 'revert-check.mjs',
        content: "import fs from 'node:fs';\nprocess.exit(fs.existsSync('FIX_APPLIED') ? 0 : 2);\n",
      },
    });
    const patchedSrv = await startFixtureServer({ patches: { idor: true } });
    try {
      const slug = 'detached-test';
      const wt = rt.getWorktrees().createFixWorktree(slug);
      fs.writeFileSync(path.join(wt.worktreePath, 'FIX_APPLIED'), '1\n', 'utf8');

      rt.addFinding({
        id: 'f-revert-cmd',
        severity: 'MED',
        title: 'Worktree command revert check',
        target: `${patchedSrv.url}/api/orders/101`,
        pocCommand: 'echo test',
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        worktreeSlug: slug,
        verificationHistory: [],
      });

      const { suite } = await rt.verifyFindingAssertions({
        findingId: 'f-revert-cmd',
        accessMode: 'workspace',
        assertions: [
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node revert-check.mjs',
            matcher: { exitCode: 0 },
          },
          {
            kind: 'revert_confirm',
            required: true,
            // In unpatched HEAD, FIX_APPLIED does not exist so script exits 2
            command: 'node revert-check.mjs',
            matcher: { exitCode: 2 },
          },
          {
            kind: 'negative_control',
            required: true,
            method: 'GET',
            url: `${patchedSrv.url}/api/orders/101`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 200, bodyIncludes: 'alice-private-note' },
          },
        ],
      });

      expect(suite.statusAfter).toBe('verified');
      expect(suite.records[1]?.passed).toBe(true);
    } finally {
      await patchedSrv.close();
    }
  });

  it('rejects unexpected HTTP 500 or empty 404 as inconclusive (never false-verified)', async () => {
    const server500 = http.createServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('Internal Error');
    });
    const server404Empty = http.createServer((_req, res) => {
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => server500.listen(0, '127.0.0.1', r));
    await new Promise<void>((r) => server404Empty.listen(0, '127.0.0.1', r));
    try {
      const port500 = (server500.address() as { port: number }).port;
      const port404 = (server404Empty.address() as { port: number }).port;
      const { rt } = createTempRepo();

      rt.addFinding({
        id: 'f-500',
        severity: 'HIGH',
        title: 'Crash-on-both-sides 500',
        target: `http://127.0.0.1:${port500}/api/search`,
        pocCommand: `curl http://127.0.0.1:${port500}/api/search`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });
      rt.addFinding({
        id: 'f-404',
        severity: 'MED',
        title: 'Route deletion 404',
        target: `http://127.0.0.1:${port404}/old`,
        pocCommand: `curl http://127.0.0.1:${port404}/old`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });

      const res500 = await rt.verifyFindingAssertions({
        findingId: 'f-500',
        accessMode: 'read-only',
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 2,
            method: 'GET',
            url: `http://127.0.0.1:${port500}/api/search`,
            matcher: { bodyExcludes: 'leak' },
          },
          {
            kind: 'negative_control',
            required: true,
            method: 'GET',
            url: `http://127.0.0.1:${port500}/api/search`,
            matcher: { status: 500 },
          },
        ],
      });
      expect(res500.suite.statusAfter).toBe('inconclusive');
      expect(res500.suite.passed).toBe(false);

      const res404 = await rt.verifyFindingAssertions({
        findingId: 'f-404',
        accessMode: 'read-only',
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 2,
            method: 'GET',
            url: `http://127.0.0.1:${port404}/old`,
            matcher: { status: 404 },
          },
          {
            kind: 'negative_control',
            required: true,
            method: 'GET',
            url: `http://127.0.0.1:${port404}/old`,
            matcher: { status: 404 },
          },
        ],
      });
      expect(res404.suite.statusAfter).toBe('inconclusive');
      expect(res404.suite.passed).toBe(false);
    } finally {
      await new Promise<void>((r) => server500.close(() => r()));
      await new Promise<void>((r) => server404Empty.close(() => r()));
    }
  });

  it('marks flaky 5-repeat exploits inconclusive and negative_control / coverage_delta failures as regression', async () => {
    let calls = 0;
    const flakyServer = http.createServer((_req, res) => {
      calls += 1;
      res.writeHead(calls % 2 === 0 ? 403 : 200, { 'content-type': 'text/plain' });
      res.end(calls % 2 === 0 ? 'blocked' : 'leaked');
    });
    await new Promise<void>((r) => flakyServer.listen(0, '127.0.0.1', r));
    try {
      const port = (flakyServer.address() as { port: number }).port;
      const { rt } = createTempRepo();
      const srv = await startFixtureServer({ patches: { idor: true } });
      try {
        rt.addFinding({
          id: 'f-flaky',
          severity: 'HIGH',
          title: 'Flaky auth check',
          target: `http://127.0.0.1:${port}/item`,
          pocCommand: `curl http://127.0.0.1:${port}/item`,
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });

        const flakyRes = await rt.verifyFindingAssertions({
          findingId: 'f-flaky',
          accessMode: 'read-only',
          assertions: [
            {
              kind: 'exploit_fails',
              required: true,
              repeats: 5,
              method: 'GET',
              url: `http://127.0.0.1:${port}/item`,
              matcher: { status: 403 },
            },
            {
              kind: 'negative_control',
              required: true,
              method: 'GET',
              url: `${srv.url}/health`,
              matcher: { status: 200 },
            },
          ],
        });
        expect(flakyRes.suite.statusAfter).toBe('inconclusive');
        expect(flakyRes.suite.records[0]?.deterministic).toBe(false);
        expect(flakyRes.suite.records[0]?.inconclusive).toBe(true);

        const covRegression = await rt.verifyFindingAssertions({
          findingId: 'f-flaky',
          accessMode: 'read-only',
          assertions: [
            {
              kind: 'negative_control',
              required: true,
              method: 'GET',
              url: `${srv.url}/api/orders/101`,
              headers: { 'x-user-id': '2' }, // owner is 1 -> broken negative control!
              matcher: { status: 200 },
            },
            {
              kind: 'coverage_delta',
              required: true,
              baselineCoveragePct: 85,
              currentCoveragePct: 78,
              matcher: { coverageDeltaMin: 0 },
            },
          ],
        });
        expect(covRegression.suite.statusAfter).toBe('regression');
        expect(covRegression.finding.testStatus).toBe('failed');
      } finally {
        await srv.close();
      }
    } finally {
      await new Promise<void>((r) => flakyServer.close(() => r()));
    }
  });

  it('transitions to partial when bypassSurvives is true and rejects aborted runs cleanly', async () => {
    const srv = await startFixtureServer({ patches: { idor: true } });
    try {
      const { rt } = createTempRepo();
      rt.addFinding({
        id: 'f-partial',
        severity: 'HIGH',
        title: 'Partial patch bypass',
        target: `${srv.url}/api/orders/102`,
        pocCommand: `curl ${srv.url}/api/orders/102`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });

      const partialRes = await rt.verifyFindingAssertions({
        findingId: 'f-partial',
        accessMode: 'read-only',
        bypassSurvives: true,
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 2,
            method: 'GET',
            url: `${srv.url}/api/orders/102`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 403 },
          },
          {
            kind: 'negative_control',
            required: true,
            method: 'GET',
            url: `${srv.url}/api/orders/101`,
            headers: { 'x-user-id': '1' },
            matcher: { status: 200 },
          },
        ],
      });
      expect(partialRes.suite.statusAfter).toBe('partial');
      expect(partialRes.suite.passed).toBe(false);

      const ac = new AbortController();
      ac.abort(new Error('Operator aborted'));
      await expect(
        rt.verifyFindingAssertions({
          findingId: 'f-partial',
          accessMode: 'read-only',
          signal: ac.signal,
          assertions: [
            {
              kind: 'negative_control',
              required: true,
              method: 'GET',
              url: `${srv.url}/health`,
              matcher: { status: 200 },
            },
          ],
        })
      ).rejects.toThrow();
    } finally {
      await srv.close();
    }
  });
});
