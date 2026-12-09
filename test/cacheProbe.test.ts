import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { KaroRuntime } from '@core/karoRuntime';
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
      expect(decVuln.probesExecuted).toBeLessThanOrEqual(3);
      expect(decVuln.items[0]?.classification).toBe('deception_confirmed');
      expect(decVuln.items[0]?.purgeGuidance).toBeTruthy();
      expect(decVuln.items[0]?.ttlSeconds).toBe(60);
      expect(fs.existsSync(path.join(dir, '.karo', 'cache', 'cache-dec-vuln.json'))).toBe(true);

      const decSafe = await rt.runCacheProbeUrl({
        runId: 'cache-dec-safe',
        url: `${safe.url}/api/profile/avatar.css`,
        authHeader: 'Bearer alice-tok',
      });
      expect(decSafe.deceptionConfirmed).toBe(false);
      expect(decSafe.items[0]?.classification).toBe('not_cached');
      expect(rt.getLedger().verify().valid).toBe(true);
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
      expect(xfh?.classification).toBe('poison_confirmed');
      expect(xfh?.purgeGuidance).toContain('x-forwarded-host');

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
  });
});
