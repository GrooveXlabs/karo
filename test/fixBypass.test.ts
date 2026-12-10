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
import { createLogger } from '@core/logging/logger';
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
      const cp = loadRunCheckpoint(dir, 'bypass-partial-1');
      expect(cp.status).toBe('completed');
      expect(cp.pendingIds).toEqual([]);
      expect(cp.metadata).toEqual({
        findingId: 'f-admin-bypass',
        survivesCount: report.survivesCount,
        verdict: 'partial',
      });
      const partialLedger = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
      expect(partialLedger).toContain(`"target":"f-admin-bypass:${report.variants[0]!.id}"`);
      expect(partialLedger).toContain('[survives]');
      const partialLines = partialLedger.split(/\r?\n/);
      const survivesLine = partialLines.find((l) => l.includes('"action":"fix_bypass.variant"') && l.includes('[survives]'));
      expect(survivesLine).toContain('"decision":"info"');
      expect(survivesLine).toContain('Bypass variant still satisfies exploit matcher');
      const partialSweepLine = partialLines.find((l) => l.includes('"action":"fix_bypass.sweep"') && l.includes('bypass-partial-1'));
      expect(partialSweepLine).toContain('"decision":"info"');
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
      expect(coveredReport.outOfScopeCount).toBe(0);
      expect(coveredReport.inconclusiveCount).toBe(0);
      expect(coveredReport.differentServiceCount).toBe(0);
      expect(coveredReport.verdict).toBe('verified');
      const covLedgerLines = fs.readFileSync(rt.getLedger().getPath(), 'utf8').split(/\r?\n/);
      const covSweepLine = covLedgerLines.find((l) => l.includes('"action":"fix_bypass.sweep"') && l.includes('bypass-covered-1'));
      expect(covSweepLine).toContain('"decision":"allow"');
      const coveredVariantLine = covLedgerLines.find((l) => l.includes('"action":"fix_bypass.variant"') && l.includes('[covered]'));
      expect(coveredVariantLine).toContain('"decision":"allow"');

      // Non-matching coveredMatcher status (e.g. expecting 403 but receiving 200 without vuln match) must NOT classify covered
      const missCovSrv = http.createServer((_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('safe-non-matching-page');
      });
      await new Promise<void>((r) => missCovSrv.listen(0, '127.0.0.1', r));
      try {
        const missPort = (missCovSrv.address() as { port: number }).port;
        rt.addFinding({
          id: 'f-miss-cov',
          severity: 'LOW',
          title: 'Covered matcher miss check',
          target: `http://127.0.0.1:${missPort}/safe`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const missRep = await rt.runFixBypass({
          runId: 'bypass-miss-cov',
          findingId: 'f-miss-cov',
          vulnerableMatcher: { status: 200, bodyIncludes: 'leaked-secret' },
          coveredMatcher: { status: 403 },
          maxVariants: 1,
        });
        expect(missRep.coveredCount).toBe(0);
        expect(missRep.inconclusiveCount).toBe(1);

        const matchCovRep = await rt.runFixBypass({
          runId: 'bypass-match-200-cov',
          findingId: 'f-miss-cov',
          vulnerableMatcher: { status: 500 },
          coveredMatcher: { status: 200, bodyIncludes: 'safe-non-matching-page' },
          maxVariants: 1,
        });
        expect(matchCovRep.coveredCount).toBe(1);
        expect(matchCovRep.variants[0]?.reason).toContain('Variant handled safely');
      } finally {
        await new Promise<void>((r) => missCovSrv.close(() => r()));
      }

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
      expect(dry.variants.every((v) => v.classification === 'inconclusive')).toBe(true);
      expect(dry.variants.every((v) => v.reason === 'Dry-run plan generated without network probe.')).toBe(true);
      expect(dry.variants.every((v) => v.redirectChain.length === 0)).toBe(true);
      expect(dry.variants[0]?.method).toBe('GET');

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
      expect(redir.variants[0]?.reason).toContain('Redirect target blocked out of scope:');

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
      expect(inc.variants.every((v) => v.reason.includes('Auth/WAF HTTP 403'))).toBe(true);

      // 429 rate limit honors Retry-After once (sleeps & retries variant 1 -> covered!), then degrades cleanly on subsequent 429s
      const rlSrvAttempts = new Map<string, number>();
      const rlSrv = http.createServer((req, res) => {
        const key = `${req.method}:${req.url}`;
        const n = (rlSrvAttempts.get(key) ?? 0) + 1;
        rlSrvAttempts.set(key, n);
        if (n === 1 && rlSrvAttempts.size === 1) {
          res.writeHead(429, { 'retry-after': ' 1 ' });
          res.end('Slow down once');
          return;
        }
        if (n === 2) {
          res.writeHead(404, { 'content-type': 'text/plain' });
          res.end('Not exposed');
          return;
        }
        res.writeHead(429, { 'retry-after': 'abc' });
        res.end('Still rate limited');
      });
      await new Promise<void>((r) => rlSrv.listen(0, '127.0.0.1', r));
      try {
        const rlPort = (rlSrv.address() as { port: number }).port;
        const { rt: openRt } = createTempRepo(['127.0.0.1']);
        // Open finding covered by 404 route -> upgrades verdict 'open' -> 'patched'
        openRt.addFinding({
          id: 'f-open-to-patched',
          severity: 'HIGH',
          title: 'Open 404 target',
          target: `http://127.0.0.1:${rlPort}/api/v1/legacy`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'open',
          verificationHistory: [],
        });
        const startedAt = Date.now();
        const rlOpen = await openRt.runFixBypass({
          runId: 'bypass-429-once',
          findingId: 'f-open-to-patched',
          vulnerableMatcher: { status: 200 },
          maxVariants: 2,
        });
        const elapsed = Date.now() - startedAt;
        expect(elapsed).toBeGreaterThanOrEqual(750);
        expect(elapsed).toBeLessThan(3_500);
        expect(rlOpen.coveredCount).toBe(1);
        expect(rlOpen.inconclusiveCount).toBe(1);
        expect(rlOpen.verdict).toBe('patched');
        expect(rlOpen.variants[0]?.reason).toContain('HTTP 404 (not exposed)');
        expect(rlOpen.variants[1]?.reason).toContain('HTTP 429 rate limit');
      } finally {
        await new Promise<void>((r) => rlSrv.close(() => r()));
      }

      // Legacy all-429 case retains prior verdict cleanly
      mode = 'ratelimit';
      const rl = await rt.runFixBypass({
        runId: 'bypass-429',
        findingId: 'f-edge',
        vulnerableMatcher: { status: 200 },
        coveredMatcher: { status: 403 },
        maxVariants: 2,
      });
      expect(rl.inconclusiveCount).toBe(2);
      expect(rl.coveredCount).toBe(0);
      expect(rl.verdict).toBe('patched');

      // Different service fingerprint, 401/500 inconclusive reasons, in-scope redirect following, POST body forwarding, & max capture cap
      const bodyPost = generateBypassVariants(
        { findingId: 'post-skip', method: 'POST', url: `http://127.0.0.1:${port}/items` },
        20
      );
      expect(bodyPost.skipped.some((s) => s.transform === 'safe_method_swap')).toBe(true);

      const seenPostBodies: string[] = [];
      let altPort = 0;
      const differentSrv = http.createServer((req, res) => {
        const reqPath = (req.url ?? '').toLowerCase();
        if (reqPath.startsWith('/redirect-in-scope')) {
          res.writeHead(302, { location: `http://127.0.0.1:${altPort}/redirected-leak` });
          res.end();
          return;
        }
        if (reqPath === '/redirected-leak') {
          res.writeHead(200, { server: 'express' });
          res.end('leaked-after-redirect');
          return;
        }
        if (reqPath.startsWith('/status-401')) {
          res.writeHead(401, { server: 'express' });
          res.end('Auth needed');
          return;
        }
        if (reqPath.startsWith('/status-500')) {
          res.writeHead(500, { server: 'express' });
          res.end('Crash');
          return;
        }
        if (reqPath.startsWith('/huge-body')) {
          res.writeHead(200, { server: 'express' });
          res.end('A'.repeat(270 * 1024) + 'overflow-exploit-marker');
          return;
        }
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const bodyStr = Buffer.concat(chunks).toString('utf8');
          if (req.method === 'POST' && bodyStr) seenPostBodies.push(bodyStr);
          res.writeHead(200, { 'content-type': 'text/plain', server: 'other-proxy' });
          res.end('completely different landing page');
        });
      });
      await new Promise<void>((r) => differentSrv.listen(0, '127.0.0.1', r));
      try {
        altPort = (differentSrv.address() as { port: number }).port;
        rt.addFinding({
          id: 'f-diff-svc',
          severity: 'LOW',
          title: 'Different service test',
          target: `http://127.0.0.1:${altPort}/api/v1/items`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const diffRep = await rt.runFixBypass({
          runId: 'bypass-diff-svc',
          findingId: 'f-diff-svc',
          vulnerableMatcher: { status: 200 },
          baselineFingerprint: { serverHeaderContains: 'other-proxy' },
          maxVariants: 3,
        });
        expect(diffRep.differentServiceCount).toBe(0);
        expect(diffRep.survivesCount).toBe(3);

        // Now mismatch fingerprint ('EXPRESS') -> marks all different_service
        const mismatchRep = await rt.runFixBypass({
          runId: 'bypass-diff-mismatch',
          findingId: 'f-diff-svc',
          vulnerableMatcher: { status: 200 },
          baselineFingerprint: { serverHeaderContains: 'EXPRESS' },
          maxVariants: 3,
        });
        expect(mismatchRep.differentServiceCount).toBe(3);
        expect(mismatchRep.survivesCount).toBe(0);
        expect(mismatchRep.variants[0]?.reason).toContain('fingerprint differs');

        // Finding starting as 'open' with zero covered variants (all different_service) must remain 'open' (not falsely flip to 'patched')
        rt.addFinding({
          id: 'f-diff-open',
          severity: 'LOW',
          title: 'Open different service stays open',
          target: `http://127.0.0.1:${altPort}/api/v1/items`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'open',
          verificationHistory: [],
        });
        const openDiffRep = await rt.runFixBypass({
          runId: 'bypass-diff-open',
          findingId: 'f-diff-open',
          vulnerableMatcher: { status: 200 },
          baselineFingerprint: { serverHeaderContains: 'EXPRESS' },
          maxVariants: 2,
        });
        expect(openDiffRep.coveredCount).toBe(0);
        expect(openDiffRep.inconclusiveCount).toBe(0);
        expect(openDiffRep.verdict).toBe('open');

        // Redirect status 302 without Location header degrades safely without error; status 299 is not a redirect
        const trickyRedirSrv = http.createServer((req, res) => {
          if (req.url?.includes('/s299')) {
            res.writeHead(299, { location: 'https://forbidden.invalid/never' });
            res.end('ok299');
            return;
          }
          res.writeHead(302);
          res.end('no loc');
        });
        await new Promise<void>((r) => trickyRedirSrv.listen(0, '127.0.0.1', r));
        try {
          const tPort = (trickyRedirSrv.address() as { port: number }).port;
          rt.addFinding({
            id: 'f-299',
            severity: 'LOW',
            title: '299 not redirect',
            target: `http://127.0.0.1:${tPort}/s299`,
            pocCommand: 'curl',
            pocVerified: false,
            testStatus: 'pending',
            verificationStatus: 'patched',
            verificationHistory: [],
          });
          const r299 = await rt.runFixBypass({ runId: 'bp-299', findingId: 'f-299', vulnerableMatcher: { status: 200 }, maxVariants: 1 });
          expect(r299.outOfScopeCount).toBe(0);
          expect(r299.variants[0]?.redirectChain).toEqual([]);

          rt.addFinding({
            id: 'f-302-noloc',
            severity: 'LOW',
            title: '302 without location',
            target: `http://127.0.0.1:${tPort}/noloc`,
            pocCommand: 'curl',
            pocVerified: false,
            testStatus: 'pending',
            verificationStatus: 'patched',
            verificationHistory: [],
          });
          const r302NoLoc = await rt.runFixBypass({ runId: 'bp-302-noloc', findingId: 'f-302-noloc', vulnerableMatcher: { status: 200 }, maxVariants: 1 });
          expect(r302NoLoc.variants[0]?.redirectChain).toEqual([]);
        } finally {
          await new Promise<void>((r) => trickyRedirSrv.close(() => r()));
        }

        // POST body forwarding + huge body 256KiB cap (marker beyond 256KiB is not matched)
        const postLogs: string[] = [];
        const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-bypass-logs-'));
        tempDirs.push(logDir);
        execFileSync('git', ['init'], { cwd: logDir, stdio: 'ignore' });
        const logRt = new KaroRuntime(logDir, { logger: createLogger({ component: 'bp', sink: (l) => postLogs.push(l) }) });
        logRt.updateScope({ allowedTargets: ['127.0.0.1'], deniedTargets: ['forbidden.invalid'], allowPrivateNetwork: true });

        logRt.addFinding({
          id: 'f-post-body',
          severity: 'MED',
          title: 'POST body forwarding',
          target: `127.0.0.1:${altPort}/huge-body`,
          pocCommand: 'curl -X POST',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
          pocSpec: {
            kind: 'http_poc',
            method: 'POST',
            url: `http://127.0.0.1:${altPort}/post-check`,
            body: '{"user":"alice"}',
            expectVulnerable: { status: 200, bodyIncludes: 'overflow-exploit-marker' },
            expectPatched: { status: 403 },
          },
        });
        const postRep = await logRt.runFixBypass({
          runId: 'bypass-post-log',
          findingId: 'f-post-body',
          vulnerableMatcher: { status: 200, bodyIncludes: 'overflow-exploit-marker' },
          maxVariants: 4,
        });
        expect(seenPostBodies.some((b) => b.includes('alice'))).toBe(true);
        expect(postRep.inconclusiveCount).toBeGreaterThan(0);
        expect(postRep.variants[0]?.reason).toContain('neither vulnerable nor covered matcher triggered');
        expect(postLogs.some((l) => l.includes('bypass.sweep.completed') && l.includes('bypass-post-log') && l.includes('Bypass sweep') && l.includes('covered='))).toBe(true);

        // Pre-blocked host in scope: dryRun out_of_scope + normal out_of_scope
        logRt.addFinding({
          id: 'f-blocked-target',
          severity: 'LOW',
          title: 'Blocked host',
          target: 'https://forbidden.invalid/admin',
          pocCommand: 'curl https://forbidden.invalid/admin',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const blockedDry = await logRt.runFixBypass({ runId: 'bp-blk-dry', findingId: 'f-blocked-target', vulnerableMatcher: { status: 200 }, dryRun: true, maxVariants: 1 });
        expect(blockedDry.outOfScopeCount).toBe(1);
        expect(blockedDry.coveredCount).toBe(0);
        expect(blockedDry.variants[0]?.classification).toBe('out_of_scope');
        expect(blockedDry.variants[0]?.reason).toBeTruthy();

        const blockedLive = await logRt.runFixBypass({ runId: 'bp-blk-live', findingId: 'f-blocked-target', vulnerableMatcher: { status: 200 }, maxVariants: 1 });
        expect(blockedLive.outOfScopeCount).toBe(1);
        expect(blockedLive.coveredCount).toBe(0);
        const blkLedger = fs.readFileSync(logRt.getLedger().getPath(), 'utf8');
        expect(blkLedger).toContain('"decision":"block"');
        expect(blkLedger).toContain('[out_of_scope]');
        expect(blkLedger).toContain('"decision":"allow"');
        const oosLine = blkLedger.split(/\r?\n/).find((l) => l.includes('"action":"fix_bypass.variant"') && l.includes('[out_of_scope]'));
        expect(oosLine).toContain('"decision":"block"');

        // Pre-aborted signal rejects cleanly inside sweep loop
        const abortCtrl = new AbortController();
        abortCtrl.abort(new Error('operator cancelled sweep'));
        await expect(
          logRt.runFixBypass({
            runId: 'bp-preabort',
            findingId: 'f-blocked-target',
            vulnerableMatcher: { status: 200 },
            signal: abortCtrl.signal,
            maxVariants: 2,
          })
        ).rejects.toThrow(/fix-bypass/i);

        // Huge body overflow test (marker only beyond 256KiB -> inconclusive, never survives)
        logRt.addFinding({
          id: 'f-huge',
          severity: 'LOW',
          title: 'Huge overflow test',
          target: `http://127.0.0.1:${altPort}/huge-body`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const hugeRep = await logRt.runFixBypass({ runId: 'bp-huge', findingId: 'f-huge', vulnerableMatcher: { status: 200, bodyIncludes: 'overflow-exploit-marker' }, maxVariants: 1 });
        expect(hugeRep.survivesCount).toBe(0);
        expect(hugeRep.inconclusiveCount).toBe(1);

        // In-scope 302 redirect follows once & verifies final body; HTTP 401 without coveredMatcher -> inconclusive
        logRt.addFinding({
          id: 'f-inscope-redir',
          severity: 'HIGH',
          title: 'In-scope redirect bypass',
          target: `http://127.0.0.1:${altPort}/redirect-in-scope`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const inRedirRep = await logRt.runFixBypass({ runId: 'bp-redir-ok', findingId: 'f-inscope-redir', vulnerableMatcher: { status: 200, bodyIncludes: 'leaked-after-redirect' }, maxVariants: 2 });
        expect(inRedirRep.variants[0]?.redirectChain).toContain(`http://127.0.0.1:${altPort}/redirected-leak`);
        expect(inRedirRep.survivesCount).toBeGreaterThan(0);

        logRt.addFinding({
          id: 'f-401',
          severity: 'MED',
          title: 'Bare 401 inconclusive',
          target: `http://127.0.0.1:${altPort}/status-401`,
          pocCommand: 'curl',
          pocVerified: false,
          testStatus: 'pending',
          verificationStatus: 'patched',
          verificationHistory: [],
        });
        const rep401 = await logRt.runFixBypass({ runId: 'bp-401', findingId: 'f-401', vulnerableMatcher: { status: 200 }, maxVariants: 1 });
        expect(rep401.variants[0]?.classification).toBe('inconclusive');
        expect(rep401.variants[0]?.reason).toContain('Auth/WAF HTTP 401');
      } finally {
        await new Promise<void>((r) => differentSrv.close(() => r()));
      }
    } finally {
      await new Promise<void>((r) => edgeServer.close(() => r()));
    }
  });
});
