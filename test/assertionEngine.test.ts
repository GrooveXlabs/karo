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
      expect(suite.totalDurationMs).toBeGreaterThanOrEqual(0);
      expect(suite.totalDurationMs).toBeLessThan(60_000);
      expect(suite.summary).toBe('All 5 assertions passed (5 required, 5 deterministic)');
      expect(suite.records.every((r) => r.durationMs >= 0 && r.durationMs < 60_000 && !r.skipped)).toBe(true);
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
      expect(res500.suite.summary).toBe('Verification inconclusive: 1/2 assertions failed or remained inconclusive');
      expect(res500.suite.records[0]?.inconclusive).toBe(true);
      expect(res500.suite.records[0]?.summary).toContain('Unexpected HTTP 500 server error');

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
      expect(res404.suite.records[0]?.summary).toContain('Empty HTTP 404 without body or header matcher');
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
      ).rejects.toThrow(/assertion suite/i);
    } finally {
      await srv.close();
    }
  });

  it('exercises HTTP/command matcher predicates, POST/HEAD bodies, 404/500 boundaries, and scope/approval/read-only guards', async () => {
    const receivedPosts: string[] = [];
    let cmdCall = 0;
    const edgeSrv = http.createServer((req, res) => {
      if (req.url === '/hdr-ok') {
        res.setHeader('X-Custom', ['alpha', 'beta']);
        res.writeHead(204, { 'content-type': 'text/plain' });
        res.end();
        return;
      }
      if (req.url === '/post-echo') {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          receivedPosts.push(`${req.method}:${Buffer.concat(chunks).toString('utf8')}`);
          res.writeHead(200, { 'content-type': 'application/json', 'x-custom': 'strict-val' });
          res.end(JSON.stringify({ ok: true }));
        });
        return;
      }
      if (req.url === '/404-with-body') {
        res.writeHead(404, { 'content-type': 'text/plain', 'x-custom': 'route-alive' });
        res.end('Not found message');
        return;
      }
      if (req.url === '/500-matched') {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end('Expected fault');
        return;
      }
      if (req.url === '/404-ws') {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('   \n  ');
        return;
      }
      if (req.url === '/499') {
        res.writeHead(499, { 'content-type': 'text/plain', 'x-flag': 'present' });
        res.end('Client closed request body');
        return;
      }
      if (req.url === '/huge') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write('A'.repeat(150 * 1024));
        res.end('B'.repeat(150 * 1024) + 'leaked-past-cap');
        return;
      }
      cmdCall += 1;
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(cmdCall % 2 === 1 ? 'stdout-ok' : 'other');
    });
    await new Promise<void>((r) => edgeSrv.listen(0, '127.0.0.1', r));
    const port = (edgeSrv.address() as { port: number }).port;

    try {
      const { dir, rt } = createTempRepo({
        extraFile: {
          name: 'cmd-matrix.mjs',
          content: [
            "import fs from 'node:fs';",
            "const mode = process.argv[2] ?? 'ok';",
            "if (mode === 'ok') { console.log('build-clean'); process.exit(0); }",
            "if (mode === 'stderr') { console.error('fatal-err'); process.exit(0); }",
            "if (mode === 'flaky') { const f = '.flaky-tick'; const n = fs.existsSync(f) ? 2 : 1; fs.writeFileSync(f, String(n)); process.exit(n === 1 ? 0 : 1); }",
            "process.exit(3);",
          ].join('\n'),
        },
      });
      rt.updateScope({ allowedTargets: ['127.0.0.1'], deniedTargets: ['forbidden.invalid'], allowPrivateNetwork: true });
      const wt = rt.getWorktrees().createFixWorktree('branch-slug');
      expect(wt.branch).toBe('karo/fix-branch-slug');

      rt.addFinding({
        id: 'f-matrix',
        severity: 'MED',
        title: 'Matcher and guard matrix',
        target: `http://127.0.0.1:${port}/post-echo`,
        pocCommand: 'curl',
        pocVerified: false,
        testStatus: 'pending',
        worktreeBranch: wt.branch,
        verificationStatus: 'patched',
        verificationHistory: [],
      });

      // Passing suite across optional failing assertion, POST body forwarding, header match, build/typecheck, worktreeBranch fallback, & exact zero-delta coverage
      const okSuite = await rt.verifyFindingAssertions({
        findingId: 'f-matrix',
        accessMode: 'workspace',
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'POST',
            url: `http://127.0.0.1:${port}/post-echo`,
            body: '{"probe":1}',
            matcher: { status: [200, 204], bodyIncludes: '"ok":true', bodyExcludes: 'leak', headerName: 'X-Custom', headerValueIncludes: 'strict-val' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/404-with-body`,
            matcher: { status: 403 }, // non-required failing -> suite STILL verified; non-empty 404 is NOT unproven
          },
          {
            kind: 'build',
            required: true,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0, stdoutIncludes: 'build-clean', stderrExcludes: 'fatal-err' },
          },
          {
            kind: 'targeted_suite',
            required: true,
            method: 'GET',
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204, headerName: 'X-Custom', headerValueIncludes: 'alpha, beta' },
          },
          {
            kind: 'typecheck',
            required: true,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0 },
          },
          {
            kind: 'coverage_delta',
            required: true,
            baselineCoveragePct: 80,
            currentCoveragePct: 80,
            matcher: { coverageDeltaMin: 0 },
          },
          {
            kind: 'negative_control',
            required: true,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0, stdoutIncludes: 'build-clean' },
          },
        ],
      });
      expect(okSuite.suite.records[0]?.deterministic).toBe(true);
      expect(okSuite.suite.records[0]?.passed, okSuite.suite.records[0]?.summary).toBe(true);
      expect(okSuite.suite.records[1]?.inconclusive).toBe(false);
      expect(okSuite.suite.records[1]?.summary).toContain('Expected status 403, got 404');
      expect(okSuite.suite.records[2]?.passed, okSuite.suite.records[2]?.summary).toBe(true);
      expect(okSuite.suite.records[3]?.passed, okSuite.suite.records[3]?.summary).toBe(true);
      expect(okSuite.suite.records[4]?.passed, okSuite.suite.records[4]?.summary).toBe(true);
      expect(okSuite.suite.records[5]?.summary).toBe('Coverage delta 0% (80% -> 80%, min required 0%)');
      expect(okSuite.suite.records[5]?.deterministic).toBe(true);
      expect(okSuite.suite.records[6]?.passed, okSuite.suite.records[6]?.summary).toBe(true);
      expect(okSuite.suite.statusAfter, okSuite.suite.summary).toBe('verified');
      expect(okSuite.suite.records[2]?.repeatsPlanned).toBe(1);
      expect(receivedPosts).toContain('POST:{"probe":1}');
      expect(okSuite.suite.summary).toBe('All 7 assertions passed (6 required, 7 deterministic)');

      // HTTP assertion matcher failure details (bodyIncludes, bodyExcludes, header missing, header value mismatch), HEAD ignores body, explicit status 500 matches
      rt.addFinding({
        id: 'f-mismatch',
        severity: 'MED',
        title: 'Mismatch details',
        target: `http://127.0.0.1:${port}/post-echo`,
        pocCommand: 'curl',
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });

      const det = await rt.verifyFindingAssertions({
        findingId: 'f-mismatch',
        accessMode: 'workspace',
        assertions: [
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'HEAD',
            url: `http://127.0.0.1:${port}/post-echo`,
            body: 'must-not-send',
            matcher: { status: 200, headerName: 'X-Missing' },
          },
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/post-echo`,
            matcher: { bodyIncludes: 'absent-needle' },
          },
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/post-echo`,
            matcher: { bodyExcludes: 'true' },
          },
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/post-echo`,
            matcher: { headerName: 'x-custom', headerValueIncludes: 'other-val' },
          },
          {
            kind: 'exploit_fails',
            required: true,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/500-matched`,
            matcher: { status: 500, bodyIncludes: 'Expected fault' },
          },
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node cmd-matrix.mjs stderr',
            matcher: { exitCode: 0, stdoutIncludes: 'missing-out' },
          },
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node cmd-matrix.mjs stderr',
            matcher: { exitCode: 0, stderrExcludes: 'fatal-err' },
          },
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node cmd-matrix.mjs fail',
            matcher: { exitCode: 0 },
          },
          {
            kind: 'targeted_suite',
            required: true,
            command: 'node cmd-matrix.mjs flaky',
            repeats: 2,
            matcher: { exitCode: 0 },
          },
        ],
      });
      expect(receivedPosts.some((p) => p.startsWith('HEAD:must-not-send'))).toBe(false);
      expect(det.suite.records[0]?.summary).toContain("Missing header 'X-Missing'");
      expect(det.suite.records[1]?.summary).toContain("Response body missing 'absent-needle'");
      expect(det.suite.records[2]?.summary).toContain("Response body still contains 'true'");
      expect(det.suite.records[3]?.summary).toContain("Header 'x-custom' missing 'other-val'");
      expect(det.suite.records[4]?.passed).toBe(true);
      expect(det.suite.records[5]?.summary).toContain("stdout missing 'missing-out'");
      expect(det.suite.records[6]?.summary).toContain("stderr still contains 'fatal-err'");
      expect(det.suite.records[7]?.summary).toContain('Expected exit code 0, got 3');
      expect(det.suite.records[7]?.deterministic).toBe(true);
      expect(det.suite.records[8]?.inconclusive).toBe(true);
      expect(det.suite.records[8]?.deterministic).toBe(false);
      expect(det.suite.statusAfter).toBe('regression');

      // Missing specs, read-only guards, disallowed command, out-of-scope URL, and denied ApprovalGate
      const guardRes = await rt.verifyFindingAssertions({
        findingId: 'f-mismatch',
        accessMode: 'read-only',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, matcher: { status: 403 } },
          { kind: 'targeted_suite', required: true, repeats: 1, matcher: { exitCode: 0 } },
          { kind: 'targeted_suite', required: true, command: 'node cmd-matrix.mjs ok', matcher: { exitCode: 0 } },
          { kind: 'build', required: true, matcher: { exitCode: 0 } },
          { kind: 'negative_control', required: true, matcher: { status: 200 } },
          { kind: 'revert_confirm', required: true, matcher: { exitCode: 1 } },
          { kind: 'revert_confirm', required: true, command: 'node cmd-matrix.mjs ok', matcher: { exitCode: 1 } },
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: 'https://forbidden.invalid/x', matcher: { status: 403 } },
        ],
      });
      expect(guardRes.suite.records[0]?.summary).toBe('Missing HTTP or command spec');
      expect(guardRes.suite.records[0]?.error).toBe('Missing assertion spec');
      expect(guardRes.suite.records[0]?.skipped).toBe(false);
      expect(guardRes.suite.records[0]?.deterministic).toBe(false);
      expect(guardRes.suite.records[0]?.durationMs).toBe(0);
      expect(guardRes.suite.records[0]?.assertionId).toMatch(/^[0-9a-f]{16}$/);
      expect(guardRes.suite.records[1]?.summary).toBe('Missing HTTP or command spec');
      expect(guardRes.suite.records[2]?.summary).toContain("Access mode 'read-only' blocks worktree command assertions");
      expect(guardRes.suite.records[3]?.summary).toBe('Missing command for command assertion');
      expect(guardRes.suite.records[4]?.summary).toContain('Negative control requires');
      expect(guardRes.suite.records[5]?.summary).toContain('Revert confirmation requires');
      expect(guardRes.suite.records[6]?.summary).toContain("Access mode 'read-only' blocks revert_confirm detached worktree execution");
      expect(guardRes.suite.records[7]?.inconclusive).toBe(true);
      expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"action":"assertion.exploit_fails"');
      expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"decision":"block"');

      // Approval denied + disallowed command + HTTP network failure + non-regression exploit failure (status remains priorStatus, NOT verified!)
      rt.getApprovalGate().setResponder(async () => ({ requestId: 'deny-1', approved: false, reason: 'Operator vetoed' }));
      const deniedRes = await rt.verifyFindingAssertions({
        findingId: 'f-mismatch',
        accessMode: 'workspace',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: `http://127.0.0.1:${port}/post-echo`, matcher: { status: 403 } },
          { kind: 'targeted_suite', required: true, command: 'node cmd-matrix.mjs ok', matcher: { exitCode: 0 } },
        ],
      });
      expect(deniedRes.suite.records[0]?.summary).toContain('Approval denied or timed out for verify');
      expect(deniedRes.suite.records[1]?.summary).toContain('Approval denied or timed out for verify');

      rt.getApprovalGate().setResponder(async () => ({ requestId: 'allow-1', approved: true }));
      const stillAlive = await rt.verifyFindingAssertions({
        findingId: 'f-mismatch',
        accessMode: 'workspace',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: `http://127.0.0.1:${port}/post-echo`, matcher: { status: 403 } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
          { kind: 'build', required: true, command: 'rm -rf /tmp/forbidden', matcher: { exitCode: 0 } },
        ],
      });
      expect(stillAlive.suite.statusAfter).toBe('regression'); // build command blocked (non-required vs required!)

      // Required exploit_fails alive WITHOUT regression -> keeps prior status 'patched' cleanly (never verified!)
      rt.addFinding({
        id: 'f-still-vuln',
        severity: 'HIGH',
        title: 'Exploit still returns 200',
        target: `http://127.0.0.1:${port}/post-echo`,
        pocCommand: 'curl',
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });
      const aliveOnly = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'read-only',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: `http://127.0.0.1:${port}/post-echo`, matcher: { status: 403 } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
        ],
      });
      expect(aliveOnly.suite.records[1]?.passed, aliveOnly.suite.records[1]?.summary).toBe(true);
      expect(aliveOnly.suite.statusAfter, aliveOnly.suite.summary).toBe('regression');
      expect(aliveOnly.suite.summary).toBe('Verification regression: 1/2 assertions failed or remained inconclusive');
      expect(aliveOnly.suite.passed).toBe(false);

      // Required typecheck failure and revert_confirm failure each trigger 'regression' individually
      const typecheckReg = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'workspace',
        assertions: [
          { kind: 'typecheck', required: true, command: 'node cmd-matrix.mjs fail', matcher: { exitCode: 0 } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
        ],
      });
      expect(typecheckReg.suite.statusAfter).toBe('regression');

      const revertReg = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'workspace',
        assertions: [
          { kind: 'revert_confirm', required: true, command: 'node cmd-matrix.mjs ok', matcher: { exitCode: 99 } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
        ],
      });
      expect(revertReg.suite.statusAfter).toBe('regression');

      // Suite without negative_control cannot reach verified -> becomes inconclusive; distinct assertion specs produce distinct hashes
      const noNeg = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'read-only',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'POST', url: `http://127.0.0.1:${port}/post-echo`, matcher: { status: 200 } },
        ],
      });
      expect(noNeg.suite.statusAfter).toBe('inconclusive');
      expect(noNeg.suite.records[0]?.assertionId).toMatch(/^[0-9a-f]{16}$/);
      expect(noNeg.suite.records[0]?.assertionId).not.toBe(noNeg.suite.records[1]?.assertionId);

      // ApprovalGate telemetry + Edge-case matrix: 404 whitespace vs content constraints, 499 vs 500 without matcher.status,
      // 256 KiB chunk cap, GET/HEAD non-body enforcement, default HTTP methods, command/header predicates,
      // coverage_delta default/negative thresholds, regressionKinds completeness, worktreeSlug auto-creation, & assertionId sensitivity
      const approvalRequests: Array<{ origin: string; actionClass: string; riskClass: string; summary: string }> = [];
      rt.getApprovalGate().setResponder(async (req) => {
        approvalRequests.push(req);
        return { requestId: `allow-${approvalRequests.length}`, approved: true };
      });

      const edgeMatrix = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'workspace',
        assertions: [
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/404-ws`,
            matcher: { status: 200 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/404-ws`,
            matcher: { status: 404, bodyIncludes: 'missing' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/404-ws`,
            matcher: { status: 404, headerName: 'x-absent' },
          },
          {
            kind: 'negative_control',
            required: false,
            baselineUrl: `http://127.0.0.1:${port}/404-ws`,
            matcher: { status: 200 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/499`,
            matcher: { status: 403 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/499`,
            matcher: { bodyIncludes: 'unexpected' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/500-matched`,
            matcher: { bodyIncludes: 'Expected fault' },
          },
          {
            kind: 'negative_control',
            required: false,
            baselineUrl: `http://127.0.0.1:${port}/500-matched`,
            matcher: { bodyIncludes: 'mismatch' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/404-with-body`,
            matcher: { status: 200 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/huge`,
            matcher: { status: 200, bodyIncludes: 'A'.repeat(64), bodyExcludes: 'leaked-past-cap' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/huge`,
            matcher: { status: 200, bodyIncludes: 'leaked-past-cap' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/post-echo`,
            body: 'get-must-not-send',
            matcher: { status: 200, headerName: 'x-custom', headerValueIncludes: 'strict-val' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'HEAD',
            url: `http://127.0.0.1:${port}/post-echo`,
            body: 'head-must-not-send',
            matcher: { status: 200 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204, headerName: 'x-custom', headerValueIncludes: 'beta' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204, headerName: 'x-custom', headerValueIncludes: 'gamma' },
          },
          {
            kind: 'exploit_fails',
            required: false,
            repeats: 1,
            method: 'GET',
            url: `http://127.0.0.1:${port}/500-matched`,
            matcher: { status: 500, bodyExcludes: 'Expected' },
          },
          {
            kind: 'revert_confirm',
            required: false,
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204 },
          },
          {
            kind: 'exploit_fails',
            required: false,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0, stdoutIncludes: 'build-clean' },
          },
          {
            kind: 'targeted_suite',
            required: false,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 2 },
          },
          {
            kind: 'targeted_suite',
            required: false,
            command: 'node cmd-matrix.mjs stderr',
            matcher: { exitCode: 0, stderrExcludes: 'fatal-err' },
          },
          {
            kind: 'targeted_suite',
            required: false,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0, stderrExcludes: 'absent-err' },
          },
          {
            kind: 'coverage_delta',
            required: false,
            baselineCoveragePct: 80,
            currentCoveragePct: 80,
            matcher: { exitCode: 0 },
          },
          {
            kind: 'coverage_delta',
            required: false,
            baselineCoveragePct: 80,
            currentCoveragePct: 76,
            matcher: { coverageDeltaMin: -5 },
          },
          {
            kind: 'coverage_delta',
            required: false,
            baselineCoveragePct: 80,
            currentCoveragePct: 76,
            matcher: { coverageDeltaMin: -3 },
          },
          {
            kind: 'coverage_delta',
            required: false,
            command: 'node cmd-matrix.mjs ok',
            matcher: { exitCode: 0, stdoutIncludes: 'build-clean' },
          },
          {
            kind: 'negative_control',
            required: false,
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204 },
          },
          {
            kind: 'negative_control',
            required: false,
            method: 'GET',
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204 },
          },
          {
            kind: 'revert_confirm',
            required: false,
            method: 'GET',
            url: `http://127.0.0.1:${port}/hdr-ok`,
            matcher: { status: 204 },
          },
        ],
      });
      expect(edgeMatrix.suite.records[0]?.inconclusive).toBe(true);
      expect(edgeMatrix.suite.records[1]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[1]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[2]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[2]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[2]?.summary).toBe("Missing header 'x-absent'");
      expect(edgeMatrix.suite.records[3]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[4]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[5]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[6]?.inconclusive).toBe(true);
      expect(edgeMatrix.suite.records[7]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[8]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[9]?.passed, edgeMatrix.suite.records[9]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[10]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[11]?.passed, edgeMatrix.suite.records[11]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[12]?.passed, edgeMatrix.suite.records[12]?.summary).toBe(true);
      expect(receivedPosts).toContain('GET:');
      expect(receivedPosts).not.toContain('GET:get-must-not-send');
      expect(receivedPosts).not.toContain('HEAD:head-must-not-send');
      expect(edgeMatrix.suite.records[13]?.passed, edgeMatrix.suite.records[13]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[13]?.summary).toBe("HTTP 204 matched header 'x-custom'");
      expect(edgeMatrix.suite.records[14]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[14]?.summary).toBe("Header 'x-custom' missing 'gamma'");
      expect(edgeMatrix.suite.records[15]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[15]?.summary).toBe("Response body still contains 'Expected'");
      expect(edgeMatrix.suite.records[16]?.passed, edgeMatrix.suite.records[16]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[17]?.repeatsPlanned).toBe(5);
      expect(edgeMatrix.suite.records[17]?.passed, edgeMatrix.suite.records[17]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[18]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[18]?.summary).toBe('Expected exit code 2, got 0');
      expect(edgeMatrix.suite.records[19]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[19]?.summary).toBe("stderr still contains 'fatal-err'");
      expect(edgeMatrix.suite.records[20]?.passed, edgeMatrix.suite.records[20]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[20]?.summary).toBe('Command exit=0 matched assertion');
      expect(edgeMatrix.suite.records[21]?.passed).toBe(true);
      expect(edgeMatrix.suite.records[21]?.deterministic).toBe(true);
      expect(edgeMatrix.suite.records[21]?.inconclusive).toBe(false);
      expect(edgeMatrix.suite.records[21]?.error).toBeUndefined();
      expect(edgeMatrix.suite.records[21]?.summary).toBe('Coverage delta 0% (80% -> 80%, min required 0%)');
      expect(edgeMatrix.suite.records[22]?.passed).toBe(true);
      expect(edgeMatrix.suite.records[23]?.passed).toBe(false);
      expect(edgeMatrix.suite.records[24]?.passed, edgeMatrix.suite.records[24]?.summary).toBe(true);
      expect(edgeMatrix.suite.records[25]?.passed, edgeMatrix.suite.records[25]?.summary).toBe(true);
      // Verify default GET method & assertionId components (kind/command/method)
      expect(edgeMatrix.suite.records[25]?.assertionId).toBe(edgeMatrix.suite.records[26]?.assertionId);
      expect(edgeMatrix.suite.records[16]?.assertionId).toBe(edgeMatrix.suite.records[27]?.assertionId);
      expect(edgeMatrix.suite.records[16]?.assertionId).not.toBe(edgeMatrix.suite.records[25]?.assertionId);
      expect(edgeMatrix.suite.records[17]?.assertionId).not.toBe(edgeMatrix.suite.records[18]?.assertionId);
      expect(edgeMatrix.suite.records[25]?.assertionId).not.toBe(noNeg.suite.records[0]?.assertionId);
      // Verify ApprovalGate payload fields for HTTP vs command assertions
      expect(approvalRequests.some((r) => r.actionClass === 'verify' && r.riskClass === 'read' && r.summary.startsWith('Run exploit_fails HTTP assertion'))).toBe(true);
      expect(approvalRequests.some((r) => r.origin === 'workspace://assertion/targeted_suite' && r.actionClass === 'verify' && r.riskClass === 'submit' && r.summary === 'Run targeted_suite command assertion: node cmd-matrix.mjs ok')).toBe(true);

      // Individually test every regressionKinds entry + auto worktreeSlug creation + ledger entries
      rt.addFinding({
        id: 'f-autowt',
        severity: 'LOW',
        title: 'Auto worktree finding',
        target: `http://127.0.0.1:${port}/hdr-ok`,
        pocCommand: 'curl',
        pocVerified: false,
        testStatus: 'pending',
        worktreeSlug: 'autowt-slug',
        verificationStatus: 'patched',
        verificationHistory: [],
      });
      const autoWtRes = await rt.verifyFindingAssertions({
        findingId: 'f-autowt',
        accessMode: 'workspace',
        assertions: [
          { kind: 'build', required: true, command: 'node --version', matcher: { exitCode: 0, stdoutIncludes: 'v' } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
        ],
      });
      expect(autoWtRes.suite.statusAfter).toBe('verified');
      expect(rt.getWorktrees().getWorktreePath('autowt-slug')).toBeTruthy();

      for (const spec of [
        { kind: 'targeted_suite' as const, command: 'node cmd-matrix.mjs fail', matcher: { exitCode: 0 } },
        { kind: 'build' as const, command: 'node cmd-matrix.mjs fail', matcher: { exitCode: 0 } },
        { kind: 'coverage_delta' as const, baselineCoveragePct: 80, currentCoveragePct: 70, matcher: { coverageDeltaMin: 0 } },
        { kind: 'negative_control' as const, method: 'GET' as const, url: `http://127.0.0.1:${port}/499`, matcher: { status: 200 } },
      ]) {
        const regRes = await rt.verifyFindingAssertions({
          findingId: 'f-still-vuln',
          accessMode: 'workspace',
          assertions: [{ ...spec, required: true }],
        });
        expect(regRes.suite.statusAfter, spec.kind).toBe('regression');
      }
      const ledgerText = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
      expect(ledgerText).toContain('"decision":"allow"');
      expect(ledgerText).toContain('"decision":"info"');

      // Closed port network error marks unproven -> inconclusive; non-required suite with passing negative_control still inconclusive (required.length > 0 guard)
      await new Promise<void>((r) => edgeSrv.close(() => r()));
      const netErr = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'read-only',
        assertions: [
          { kind: 'exploit_fails', required: true, repeats: 1, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
          { kind: 'negative_control', required: true, method: 'GET', url: `http://127.0.0.1:${port}/hdr-ok`, matcher: { status: 204 } },
        ],
      });
      expect(netErr.suite.statusAfter).toBe('inconclusive');
      expect(netErr.suite.records[0]?.error).toBeTruthy();

      const noReq = await rt.verifyFindingAssertions({
        findingId: 'f-still-vuln',
        accessMode: 'workspace',
        assertions: [
          { kind: 'negative_control', required: false, command: 'node --version', matcher: { exitCode: 0, stdoutIncludes: 'v' } },
        ],
      });
      expect(noReq.suite.statusAfter).toBe('inconclusive');
      expect(noReq.suite.summary).toBe('Verification inconclusive: 0/1 assertions failed or remained inconclusive');
      expect(dir.length).toBeGreaterThan(0);
    } finally {
      await new Promise<void>((r) => {
        if (edgeSrv.listening) {
          edgeSrv.close(() => r());
        } else {
          r();
        }
      });
    }
  });
});
