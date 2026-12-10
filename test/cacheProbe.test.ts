import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { createLogger } from '@core/logging/logger';
import { KaroRuntime } from '@core/karoRuntime';
import { KaroError } from '@errors/codes';
import { startFixtureServer } from './fixtures/vuln-app/server';

const tempDirs: string[] = [];

function createRepo(allowedTargets = ['127.0.0.1']): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-cache-'));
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

describe('§9 cacheProbe deception & poisoning verification', () => {
  it('confirms web cache deception on unpatched vuln-app and clears when patches.cache is enabled', async () => {
    const vuln = await startFixtureServer({ patches: { cache: false } });
    const safe = await startFixtureServer({ patches: { cache: true } });
    try {
      const { dir, rt } = createRepo();
      const decVuln = await rt.runCacheProbeUrl({
        runId: 'cache-dec-vuln',
        url: `${vuln.url}/api/profile/avatar.css`,
        authHeader: 'Bearer alice-tok',
      });
      expect(decVuln.deceptionConfirmed).toBe(true);
      expect(decVuln.poisonConfirmed).toBe(false);
      expect(decVuln.probesExecuted).toBeLessThanOrEqual(3);
      expect(decVuln.items[0]?.kind).toBe('deception');
      expect(decVuln.items[0]?.technique).toBe('static_extension_suffix');
      expect(decVuln.items[0]?.classification).toBe('deception_confirmed');
      expect(decVuln.items[0]?.purgeGuidance).toBeTruthy();
      expect(decVuln.items[0]?.ttlSeconds).toBe(60);
      expect(fs.existsSync(path.join(dir, '.karo', 'cache', 'cache-dec-vuln.json'))).toBe(true);
      expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"decision":"info"');

      const decSafe = await rt.runCacheProbeUrl({
        runId: 'cache-dec-safe',
        url: `${safe.url}/api/profile/avatar.css`,
        authHeader: 'Bearer alice-tok',
      });
      expect(decSafe.deceptionConfirmed).toBe(false);
      expect(decSafe.items[0]?.classification).toBe('not_cached');
      expect(decSafe.items[0]?.reason).toContain('No shared caching observed.');
      expect(rt.getLedger().verify().valid).toBe(true);
      const ledgerLines = fs.readFileSync(rt.getLedger().getPath(), 'utf8');
      expect(ledgerLines).toContain('"decision":"info"');
      expect(ledgerLines).toContain('"decision":"allow"');
    } finally {
      await vuln.close();
      await safe.close();
    }
  });

  it('confirms cache poisoning on /api/landing while keeping reflection-only /api/echo-header unverifiable', async () => {
    const vuln = await startFixtureServer({ patches: { cache: false } });
    try {
      const { rt } = createRepo();
      const poisonRep = await rt.runCacheProbeUrl({
        runId: 'cache-poison-vuln',
        url: `${vuln.url}/api/landing`,
      });
      expect(poisonRep.poisonConfirmed).toBe(true);
      const xfh = poisonRep.items.find((i) => i.technique === 'unkeyed_x-forwarded-host');
      expect(xfh?.kind).toBe('poison');
      expect(xfh?.classification).toBe('poison_confirmed');
      expect(xfh?.purgeGuidance).toContain('x-forwarded-host');
      expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"decision":"info"');

      const echoRep = await rt.runCacheProbeUrl({
        runId: 'cache-echo-reflect',
        url: `${vuln.url}/api/echo-header`,
      });
      expect(echoRep.poisonConfirmed).toBe(false);
      const echoXfh = echoRep.items.find((i) => i.technique === 'unkeyed_x-forwarded-host');
      expect(echoXfh?.classification).toBe('reflection_unverifiable');
    } finally {
      await vuln.close();
    }
  });

  it('rejects out-of-scope targets, enforces probe cap <= 3, and honors Vary header key isolation via mock fetchFn', async () => {
    const { rt } = createRepo(['staging.example.test']);
    await expect(
      rt.runCacheProbeUrl({
        url: 'https://forbidden.invalid/api/landing',
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      })
    ).rejects.toThrow(/out-of-scope/i);

    let callCount = 0;
    const varyRes = await rt.runCacheProbeUrl({
      runId: 'cache-vary-mock',
      url: 'https://staging.example.test/landing',
      maxProbesPerPath: 99, // Must clamp to 3
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async (req) => {
        callCount += 1;
        const xfh = req.headers['x-forwarded-host'];
        return {
          status: 200,
          headers: {
            'cache-control': 'public, max-age=120',
            vary: 'Accept-Encoding, X-Forwarded-Host',
          },
          body: xfh ? `reflected:${xfh}` : 'reflected:karocn-none',
        };
      },
    });
    expect(varyRes.probesExecuted).toBeLessThanOrEqual(3);
    expect(varyRes.poisonConfirmed).toBe(false);
    expect(callCount).toBeLessThanOrEqual(6);

    // HTTP 304 + X-Cache: HIT with auth -> deception_possible; without auth -> cached; maxProbesPerPath=1
    const decPossible = await rt.runCacheProbeUrl({
      runId: 'invalid/run/id',
      url: 'https://staging.example.test/static',
      authHeader: 'Bearer tok123',
      maxProbesPerPath: 1,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        status: 304,
        headers: { 'x-cache': 'HIT', 'cache-control': 'public', age: '15' },
        body: '',
      }),
    });
    expect(decPossible.probesExecuted).toBe(1);
    expect(decPossible.items[0]?.classification).toBe('deception_possible');
    expect(decPossible.items[0]?.ttlSeconds).toBe(15);

    const publicCached = await rt.runCacheProbeUrl({
      url: 'https://staging.example.test/pub.css',
      maxProbesPerPath: 2,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        status: 200,
        headers: { 'cache-control': 'public, max-age=30' },
        body: 'body {}',
      }),
    });
    expect(publicCached.probesExecuted).toBe(2);
    expect(publicCached.items[0]?.classification).toBe('cached');
    expect(publicCached.items[0]?.reason).toContain('public cache headers');
    expect(publicCached.items[1]?.classification).toBe('not_poisoned');
    expect(publicCached.items[1]?.reason).toContain('did not reflect');

    // Explicit dotted canary preserves full host, while omitted canary auto-generates karocn-<hex>.example.test
    const dottedCanaries: string[] = [];
    await rt.runCacheProbeUrl({
      url: 'https://staging.example.test/canary-dot',
      canary: 'custom.attacker.test',
      maxProbesPerPath: 2,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async (req) => {
        if (req.headers['x-forwarded-host']) dottedCanaries.push(req.headers['x-forwarded-host']);
        return { status: 200, headers: {}, body: '' };
      },
    });
    expect(dottedCanaries).toEqual(['custom.attacker.test']);

    const autoCanaries: string[] = [];
    const autoRep = await rt.runCacheProbeUrl({
      url: 'https://staging.example.test/canary-auto',
      maxProbesPerPath: 2,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async (req) => {
        if (req.headers['x-forwarded-host']) autoCanaries.push(req.headers['x-forwarded-host']);
        return { status: 200, headers: {}, body: '' };
      },
    });
    expect(autoCanaries[0]).toMatch(/^karocn-[0-9a-f]{12}\.example\.test$/);
    expect(autoRep.items[1]?.targetUrl).toMatch(/\?_kcb=karocn-[0-9a-f]{12}-1$/);

    // Trailing slash normalization, 401/403/private/x-cache:miss classifications, age=0, all 7 headers + secret redaction
    const logLines: string[] = [];
    const customLogger = createLogger({ component: 'cache', sink: (l) => logLines.push(l) });
    const loggedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-cache-logged-'));
    tempDirs.push(loggedDir);
    execFileSync('git', ['init'], { cwd: loggedDir, stdio: 'ignore' });
    const loggedRt = new KaroRuntime(loggedDir, { logger: customLogger });
    loggedRt.updateScope({ allowedTargets: ['staging.example.test'], deniedTargets: ['forbidden.invalid'], allowPrivateNetwork: true });
    const slashPrivate = await loggedRt.runCacheProbeUrl({
      runId: 'slash-private',
      url: 'https://staging.example.test/api/',
      maxProbesPerPath: 3,
      canary: 'canary-tok',
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async (req) => {
        const isPoison = req.url.includes('_kcb=');
        if (!isPoison) {
          return {
            status: 200,
            headers: {
              'cache-control': 'PRIVATE',
              'x-cache': 'HIT',
              pragma: ('sk-' + 'karoCacheSecret123456789'),
              etag: '"v1"',
              vary: 'Accept',
              'cf-cache-status': 'hit',
              age: '0',
            } as Record<string, string>,
            body: 'email: alice@test',
          };
        }
        if (req.headers['x-forwarded-host']) {
          return {
            status: 200,
            headers: { location: `https://${req.headers['x-forwarded-host']}/` } as Record<string, string>,
            body: '',
          };
        }
        if (req.url.endsWith('-1')) {
          return {
            status: 200,
            headers: { 'cache-control': 'public', vary: 'Accept-Encoding' } as Record<string, string>,
            body: '',
          };
        }
        return {
          status: 200,
          headers: { 'cache-control': 'public', location: 'https://canary-tok.example.test/' } as Record<string, string>,
          body: '',
        };
      },
    });
    expect(slashPrivate.probesExecuted).toBe(3);
    expect(slashPrivate.items[0]?.probeId).toMatch(/^[0-9a-f]{12}$/);
    expect(slashPrivate.items[1]?.probeId).toMatch(/^[0-9a-f]{12}$/);
    expect(slashPrivate.items[1]?.probeId).not.toBe(slashPrivate.items[2]?.probeId);
    expect(slashPrivate.items[0]?.targetUrl).toBe('https://staging.example.test/api/karo-probe.css');
    expect(slashPrivate.items[0]?.classification).toBe('not_cached');
    expect(slashPrivate.items[0]?.reason).toContain('no-store/private');
    expect(slashPrivate.items[0]?.ttlSeconds).toBe(0);
    expect(slashPrivate.items[0]?.cacheHeaders?.['cache-control']).toBe('PRIVATE');
    expect(slashPrivate.items[0]?.cacheHeaders?.['x-cache']).toBe('HIT');
    expect(slashPrivate.items[0]?.cacheHeaders?.['age']).toBe('0');
    expect(slashPrivate.items[0]?.cacheHeaders?.['vary']).toBe('Accept');
    expect(slashPrivate.items[0]?.cacheHeaders?.['cf-cache-status']).toBe('hit');
    expect(slashPrivate.items[0]?.cacheHeaders?.['pragma']).not.toContain(('sk-' + 'karoCacheSecret123456789'));
    expect(slashPrivate.items[0]?.cacheHeaders?.['etag']).toBe('"v1"');
    expect(slashPrivate.items[1]?.kind).toBe('poison');
    expect(slashPrivate.items[1]?.targetUrl).toContain('_kcb=canary-tok-1');
    expect(slashPrivate.items[1]?.classification).toBe('reflection_unverifiable');
    expect(slashPrivate.items[1]?.reason).toContain('Request 1 only');
    expect(slashPrivate.items[2]?.technique).toBe('unkeyed_x-host');
    expect(slashPrivate.items[2]?.targetUrl).toContain('_kcb=canary-tok-2');
    expect(slashPrivate.items[2]?.classification).toBe('poison_confirmed');
    expect(slashPrivate.items[2]?.reason).toContain('(cached)');
    expect(logLines.some((l) => l.includes('cache.probe.completed') && l.includes('Cache probe completed on https://staging.example.test/api/') && l.includes('"probesExecuted":3'))).toBe(true);

    // 401, 403, x-cache: miss, and no-headers -> not_cached/cached branches; no-auth 304 -> cached
    for (const [status, headers, expectedClass, reasonSubstr] of [
      [401, {}, 'not_cached', '401'],
      [403, {}, 'not_cached', '403'],
      [200, { 'x-cache': 'MISS', age: 'invalid' }, 'cached', 'public cache'],
      [200, {}, 'not_cached', 'No shared caching'],
      [304, { 'x-cache': 'HIT' }, 'cached', 'Shared cache HIT'],
    ] as const) {
      const res = await rt.runCacheProbeUrl({
        url: 'https://staging.example.test/check',
        maxProbesPerPath: 1,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchFn: async () => ({ status, headers: { ...headers }, body: '' }),
      });
      expect(res.items[0]?.classification).toBe(expectedClass);
      expect(res.items[0]?.reason).toContain(reasonSubstr);
      if (status === 304) {
        expect(res.items[0]?.purgeGuidance).toContain('CDN cache rules');
      }
    }

    // Auth + 200 + x-cache: HIT + cf-cache-status: hit (no sensitive markers) -> deception_possible
    const hit200 = await rt.runCacheProbeUrl({
      url: 'https://staging.example.test/doc.css',
      authHeader: 'Bearer tok',
      maxProbesPerPath: 1,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ status: 200, headers: { 'x-cache': 'HIT', 'cf-cache-status': 'hit' }, body: 'plain text' }),
    });
    expect(hit200.items[0]?.classification).toBe('deception_possible');

    // Out-of-scope error contract + empty DNS IPs + aborted signal rejection
    try {
      await rt.runCacheProbeUrl({
        url: 'https://forbidden.invalid/api/landing',
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      });
      throw new Error('expected block');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_SCOPE_CACHE_BLOCKED');
      expect(k.errorClass).toBe('scope');
      expect(k.fix).toContain('karo.scope.json');
    }

    await expect(
      rt.runCacheProbeUrl({
        url: 'https://staging.example.test/empty-dns',
        dnsLookup: async () => [],
      })
    ).rejects.toThrow(/KaroError|KARO_SCOPE_CACHE_BLOCKED|DNS/i);

    const aborted = new AbortController();
    aborted.abort();
    await expect(
      rt.runCacheProbeUrl({
        url: 'https://staging.example.test/aborted',
        signal: aborted.signal,
        dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchFn: async () => ({ status: 200, headers: {}, body: 'x' }),
      })
    ).rejects.toThrow(/cache-probe/i);

    // Localhost HTTP server verifies pinnedHttpGet 256KiB cap (sensitive marker beyond 256KiB must NOT trigger deception_confirmed)
    const { rt: localRt } = createRepo(['127.0.0.1']);
    const bigServer = http.createServer((_req, res) => {
      res.setHeader('X-Multi', ['a', 'b']);
      res.end('Z'.repeat(270 * 1024) + '{"email":"overflow@test"}');
    });
    await new Promise<void>((resolve) => bigServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = bigServer.address() as { port: number };
    try {
      const bigRep = await localRt.runCacheProbeUrl({
        url: `http://127.0.0.1:${addr.port}/huge`,
        authHeader: 'Bearer tok',
        maxProbesPerPath: 1,
      });
      expect(bigRep.items[0]?.classification).toBe('not_cached');
    } finally {
      await new Promise<void>((resolve) => bigServer.close(() => resolve()));
    }
  });
});
