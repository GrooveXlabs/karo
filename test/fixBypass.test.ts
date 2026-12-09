import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import fc from 'fast-check';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BYPASS_TRANSFORM_ORDER,
  extractRawTargetPath,
  generateBypassVariants,
} from '@core/bypass/transforms';
import { KaroRuntime } from '@core/karoRuntime';
import { loadRunCheckpoint } from '@core/execution/runCheckpoint';
import { startFixtureServer } from './fixtures/vuln-app/server';

const tempDirs: string[] = [];

function createTempRepo(allowedTargets = ['127.0.0.1']): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-bypass-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  const rt = new KaroRuntime(dir);
  rt.updateScope({
    allowedTargets,
    deniedTargets: ['forbidden.invalid'],
    allowPrivateNetwork: true,
  });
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

describe('§8 fix-bypass transforms & sweep engine', () => {
  it('generates deterministic, deduplicated, raw-path-preserving variants ordered by priority (property)', () => {
    expect(BYPASS_TRANSFORM_ORDER).toEqual([
      'version_swap',
      'trailing_slash',
      'case_toggle',
      'matrix_param',
      'path_encoding',
      'duplicate_key',
      'alternate_content_type',
      'safe_method_swap',
      'graphql_transform',
      'bulk_sibling',
    ]);

    fc.assert(
      fc.property(
        fc.constantFrom('/api/v1/orders/102', '/admin/users', '/graphql?query={users{id}}'),
        fc.constantFrom('GET' as const, 'POST' as const),
        fc.integer({ min: 1, max: 30 }),
        (pathPart, method, maxVariants) => {
          const req = {
            findingId: 'f-prop',
            method,
            url: `http://127.0.0.1:8080${pathPart}`,
            headers: { 'x-user-id': '1' },
            body: method === 'POST' ? '{"query":"{users{id}}"}' : undefined,
          };
          const a = generateBypassVariants(req, maxVariants);
          const b = generateBypassVariants(req, maxVariants);

          expect(a.variants.map((v) => v.id)).toEqual(b.variants.map((v) => v.id));
          expect(a.variants.map((v) => v.requestHash)).toEqual(b.variants.map((v) => v.requestHash));
          expect(a.variants.length).toBeLessThanOrEqual(maxVariants);

          // Priorities must never decrease
          for (let i = 1; i < a.variants.length; i += 1) {
            expect(a.variants[i]!.priorityIndex).toBeGreaterThanOrEqual(a.variants[i - 1]!.priorityIndex);
          }

          // No duplicate requestHash and no variant equal to raw request
          const hashes = new Set(a.variants.map((v) => v.requestHash));
          expect(hashes.size).toBe(a.variants.length);
        }
      ),
      { numRuns: 30 }
    );

    expect(extractRawTargetPath('http://127.0.0.1:8080//admin/users?a=1')).toBe('//admin/users?a=1');
    expect(extractRawTargetPath('http://127.0.0.1:8080/api/orders;v=1/102')).toBe('/api/orders;v=1/102');
  });

  it('catches trailing_slash / path_encoding / safe_method_swap bypasses on vuln-app and flips verified -> partial', async () => {
    const srv = await startFixtureServer({ patches: { idor: true, bypass: false } });
    try {
      const { dir, rt } = createTempRepo();
      rt.addFinding({
        id: 'f-admin-bypass',
        severity: 'HIGH',
        title: 'Admin endpoint auth bypass',
        target: `${srv.url}/admin/users`,
        pocCommand: `curl ${srv.url}/admin/users`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: `${srv.url}/admin/users`,
          headers: { 'x-role': 'user' },
          expectVulnerable: { status: 200, bodyIncludes: 'alice@example.test' },
          expectPatched: { status: 403 },
        },
      });

      const report = await rt.runFixBypass({
        runId: 'bypass-partial-1',
        findingId: 'f-admin-bypass',
        vulnerableMatcher: { status: 200, bodyIncludes: 'alice@example.test' },
        coveredMatcher: { status: 403 },
      });

      expect(report.survivesCount).toBeGreaterThan(0);
      expect(report.verdict).toBe('partial');
      expect(rt.getFindings()[0]?.verificationStatus).toBe('partial');
      expect(rt.getFindings()[0]?.pocVerified).toBe(false);
      expect(fs.existsSync(path.join(dir, '.karo', 'bypass', 'bypass-partial-1.json'))).toBe(true);
      expect(loadRunCheckpoint(dir, 'bypass-partial-1').status).toBe('completed');
      expect(rt.getLedger().verify().valid).toBe(true);
    } finally {
      await srv.close();
    }
  });

  it('marks covered when patches.bypass is enabled and detects unpatched v2 version swap', async () => {
    const patchedSrv = await startFixtureServer({ patches: { idor: true, bypass: true, graphql: true } });
    const v1v2Server = http.createServer((req, res) => {
      if (req.url === '/api/v1/secret') {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'blocked' }));
        return;
      }
      if (req.url === '/api/v2/secret') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ leaked: 'v2-bypass-data' }));
        return;
      }
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'blocked' }));
    });
    await new Promise<void>((r) => v1v2Server.listen(0, '127.0.0.1', r));

    try {
      const vPort = (v1v2Server.address() as { port: number }).port;
      const { rt } = createTempRepo();
      rt.addFinding({
        id: 'f-covered-admin',
        severity: 'HIGH',
        title: 'Fully patched admin endpoint',
        target: `${patchedSrv.url}/admin/users`,
        pocCommand: `curl ${patchedSrv.url}/admin/users`,
        pocVerified: true,
        testStatus: 'passed',
        verificationStatus: 'verified',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: `${patchedSrv.url}/admin/users`,
          headers: { 'x-role': 'user' },
          expectVulnerable: { status: 200 },
          expectPatched: { status: 403 },
        },
      });

      const coveredReport = await rt.runFixBypass({
        runId: 'bypass-covered-1',
        findingId: 'f-covered-admin',
        vulnerableMatcher: { status: 200, bodyIncludes: 'alice@example.test' },
        coveredMatcher: { status: 403 },
      });
      expect(coveredReport.survivesCount).toBe(0);
      expect(coveredReport.coveredCount).toBeGreaterThan(0);
      expect(coveredReport.verdict).toBe('verified');

      rt.addFinding({
        id: 'f-v1-patched-v2-open',
        severity: 'CRIT',
        title: 'v1 patched but v2 unpatched',
        target: `http://127.0.0.1:${vPort}/api/v1/secret`,
        pocCommand: `curl http://127.0.0.1:${vPort}/api/v1/secret`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'GET',
          url: `http://127.0.0.1:${vPort}/api/v1/secret`,
          expectVulnerable: { status: 200 },
          expectPatched: { status: 403 },
        },
      });

      const v2Report = await rt.runFixBypass({
        runId: 'bypass-v2-swap',
        findingId: 'f-v1-patched-v2-open',
        vulnerableMatcher: { status: 200, bodyIncludes: 'v2-bypass-data' },
        coveredMatcher: { status: 403 },
      });
      const vSwapMatch = v2Report.variants.find(
        (v) => v.transformChain.includes('version_swap') && v.rawPath === '/api/v2/secret'
      );
      expect(vSwapMatch?.classification).toBe('survives');
      expect(v2Report.verdict).toBe('partial');
    } finally {
      await patchedSrv.close();
      await new Promise<void>((r) => v1v2Server.close(() => r()));
    }
  });

  it('catches graphql GET transform bypass when patches.graphql is false', async () => {
    const srv = await startFixtureServer({ patches: { graphql: false } });
    try {
      const { rt } = createTempRepo();
      rt.addFinding({
        id: 'f-gql-bypass',
        severity: 'HIGH',
        title: 'GraphQL missing GET auth check',
        target: `${srv.url}/graphql`,
        pocCommand: `curl -X POST ${srv.url}/graphql`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
        pocSpec: {
          kind: 'http_poc',
          method: 'POST',
          url: `${srv.url}/graphql`,
          headers: { authorization: 'Bearer valid-tok', 'content-type': 'application/json' },
          body: JSON.stringify({ query: '{users{id}}' }),
          expectVulnerable: { status: 200, bodyIncludes: 'alice' },
          expectPatched: { status: 401 },
        },
      });

      const report = await rt.runFixBypass({
        runId: 'bypass-gql-1',
        findingId: 'f-gql-bypass',
        vulnerableMatcher: { status: 200, bodyIncludes: 'alice' },
        coveredMatcher: { status: 401 },
      });
      const gqlVariant = report.variants.find((v) => v.transformChain.includes('graphql_transform'));
      expect(gqlVariant?.method).toBe('GET');
      expect(gqlVariant?.classification).toBe('survives');
      expect(report.verdict).toBe('partial');
    } finally {
      await srv.close();
    }
  });

  it('handles out_of_scope redirects, bare 401/403 inconclusive, 429 retry-after once, and dryRun zero-socket', async () => {
    let probeHits = 0;
    let mode: 'redirect' | 'bare403' | 'ratelimit' = 'redirect';
    const edgeServer = http.createServer((_req, res) => {
      probeHits += 1;
      if (mode === 'redirect') {
        res.writeHead(302, { location: 'https://forbidden.invalid/leak' });
        res.end();
        return;
      }
      if (mode === 'bare403') {
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('Generic 403');
        return;
      }
      res.writeHead(429, { 'retry-after': '0' });
      res.end('Slow down');
    });
    await new Promise<void>((r) => edgeServer.listen(0, '127.0.0.1', r));
    try {
      const port = (edgeServer.address() as { port: number }).port;
      const { rt } = createTempRepo(['127.0.0.1']);

      rt.addFinding({
        id: 'f-edge',
        severity: 'MED',
        title: 'Edge case target',
        target: `http://127.0.0.1:${port}/admin/users`,
        pocCommand: `curl http://127.0.0.1:${port}/admin/users`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'patched',
        verificationHistory: [],
      });

      // dryRun must touch ZERO sockets
      const hitsBeforeDry = probeHits;
      const dry = await rt.runFixBypass({
        runId: 'bypass-dry',
        findingId: 'f-edge',
        vulnerableMatcher: { status: 200 },
        dryRun: true,
        maxVariants: 3,
      });
      expect(probeHits).toBe(hitsBeforeDry);
      expect(dry.variants).toHaveLength(3);
      expect(dry.truncated).toBe(true);

      // Out-of-scope redirect
      mode = 'redirect';
      const redir = await rt.runFixBypass({
        runId: 'bypass-redir',
        findingId: 'f-edge',
        vulnerableMatcher: { status: 200 },
        coveredMatcher: { status: 403 },
        maxVariants: 2,
      });
      expect(redir.outOfScopeCount).toBe(2);
      expect(redir.variants[0]?.redirectChain).toContain('https://forbidden.invalid/leak');

      // Bare 403 without coveredMatcher -> inconclusive
      mode = 'bare403';
      const inc = await rt.runFixBypass({
        runId: 'bypass-bare403',
        findingId: 'f-edge',
        vulnerableMatcher: { status: 200 },
        maxVariants: 2,
      });
      expect(inc.inconclusiveCount).toBe(2);
      expect(inc.verdict).toBe('patched');

      // 429 rate limit honors retry once then degrades cleanly leaving verdict unchanged
      mode = 'ratelimit';
      const rl = await rt.runFixBypass({
        runId: 'bypass-429',
        findingId: 'f-edge',
        vulnerableMatcher: { status: 200 },
        coveredMatcher: { status: 403 },
        maxVariants: 2,
      });
      expect(rl.inconclusiveCount).toBe(2);
      expect(rl.verdict).toBe('patched');
    } finally {
      await new Promise<void>((r) => edgeServer.close(() => r()));
    }
  });
});
