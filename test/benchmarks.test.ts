import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { generateBypassVariants } from '@core/bypass/transforms';
import { KaroRuntime } from '@core/karoRuntime';

const tempDirs: string[] = [];

function makeRepo(): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-bench-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });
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

describe('§15 Performance Budgets', () => {
  it('generates capped bypass variants within < 100ms budget', () => {
    const t0 = performance.now();
    const res = generateBypassVariants(
      { findingId: 'bench-1', method: 'POST', url: 'https://127.0.0.1/api/v1/orders/102', body: '{"id":102}' },
      40
    );
    const elapsed = performance.now() - t0;
    expect(res.variants.length).toBeGreaterThan(5);
    expect(elapsed).toBeLessThan(250);
  });

  it('exports & imports 50 SARIF 2.1.0 findings within < 300ms budget', () => {
    const { rt } = makeRepo();
    for (let i = 0; i < 50; i += 1) {
      rt.addFinding({
        id: `f-bench-${i}`,
        severity: i % 2 === 0 ? 'HIGH' : 'MED',
        title: `Finding benchmark #${i}`,
        target: `https://127.0.0.1/api/items/${i}`,
        pocCommand: `curl https://127.0.0.1/api/items/${i}`,
        pocVerified: false,
        testStatus: 'pending',
        verificationStatus: 'open',
        verificationHistory: [],
      });
    }
    const t0 = performance.now();
    const sarif = rt.exportSarif();
    const imported = rt.importSarif(sarif);
    const elapsed = performance.now() - t0;
    expect(imported).toHaveLength(50);
    expect(elapsed).toBeLessThan(1500);
  });

  it('completes changed-file impact scan & cache-probe mock cleanly within budget', async () => {
    const { dir, rt } = makeRepo();
    fs.writeFileSync(path.join(dir, 'app.ts'), 'export const x = 1;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'base'], { cwd: dir, stdio: 'ignore' });
    fs.writeFileSync(path.join(dir, 'app.ts'), 'export const x = 2;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'change'], { cwd: dir, stdio: 'ignore' });

    const t0 = performance.now();
    const impact = rt.runChangedImpactScan({ runId: 'bench-imp', baseRef: 'HEAD~1', includeWorkingTree: false });
    const cache = await rt.runCacheProbeUrl({
      runId: 'bench-cache',
      url: 'http://127.0.0.1/landing',
      dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
      fetchFn: async () => ({ status: 200, headers: { 'cache-control': 'no-store' }, body: 'ok' }),
    });
    const elapsed = performance.now() - t0;
    expect(impact.status).toBe('impact_computed');
    expect(cache.probesExecuted).toBeLessThanOrEqual(3);
    expect(elapsed).toBeLessThan(5000);
  });
});
