import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { KaroRuntime } from '@core/karoRuntime';

const tempDirs: string[] = [];

function initGitWorkspace(): { dir: string; rt: KaroRuntime } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-impact-'));
  tempDirs.push(dir);
  execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });
  return { dir, rt: new KaroRuntime(dir) };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('§11 changed-file impact scanner (git diff --name-status -M)', () => {
  it('returns nothing_changed (exit 0) cleanly when no files changed', () => {
    const { dir, rt } = initGitWorkspace();
    fs.writeFileSync(path.join(dir, 'index.ts'), 'export const v = 1;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'base'], { cwd: dir, stdio: 'ignore' });

    const res = rt.runChangedImpactScan({ runId: 'impact-empty', baseRef: 'HEAD', strict: true });
    expect(res.status).toBe('nothing_changed');
    expect(res.exitCode).toBe(0);
    expect(res.coverageGap).toBe(false);
  });

  it('walks reverse importers, extracts affected endpoints, ignores binaries/lockfiles, and flags strict coverage_gap', () => {
    const { dir, rt } = initGitWorkspace();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'auth.ts'), 'export function checkAuth() { return true; }\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'src', 'routes.ts'),
      "import { checkAuth } from './auth';\napp.get('/api/orders/:id', () => checkAuth());\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(dir, 'src', 'orphan.ts'),
      'export const uncovered = 42;\n',
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'src', 'legacy.ts'), 'export const oldName = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, 'test', 'auth.test.ts'),
      "import { checkAuth } from '../src/auth';\ncheckAuth();\n",
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'package-lock.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(dir, 'logo.png'), 'PNG', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'initial commit'], { cwd: dir, stdio: 'ignore' });

    // Edit auth.ts, orphan.ts, rename legacy.ts -> modern.ts, modify lockfile & binary
    fs.writeFileSync(path.join(dir, 'src', 'auth.ts'), 'export function checkAuth() { return false; }\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'orphan.ts'), 'export const uncovered = 99;\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'package-lock.json'), '{"lock":2}', 'utf8');
    fs.writeFileSync(path.join(dir, 'logo.png'), 'PNG2', 'utf8');
    execFileSync('git', ['mv', 'src/legacy.ts', 'src/modern.ts'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'feature diff'], { cwd: dir, stdio: 'ignore' });

    const nonStrict = rt.runChangedImpactScan({
      runId: 'impact-walk',
      baseRef: 'HEAD~1',
      strict: false,
      includeWorkingTree: false,
    });
    expect(nonStrict.status).toBe('impact_computed');
    expect(nonStrict.exitCode).toBe(0);
    expect(nonStrict.importers).toContain('src/routes.ts');
    expect(nonStrict.affectedEndpoints).toContain('/api/orders/:id');
    expect(nonStrict.targetedTests).toContain('test/auth.test.ts');
    expect(nonStrict.ignoredFiles.some((i) => i.path === 'package-lock.json' && i.reason === 'lockfile')).toBe(true);
    expect(nonStrict.ignoredFiles.some((i) => i.path === 'logo.png')).toBe(true);
    expect(nonStrict.changedFiles.some((c) => c.status === 'R' && c.path === 'src/modern.ts')).toBe(true);

    // Strict mode must exit 1 (OVER_THRESHOLD) due to uncovered source files (orphan.ts / modern.ts)
    const strict = rt.runChangedImpactScan({
      runId: 'impact-strict',
      baseRef: 'HEAD~1',
      strict: true,
      includeWorkingTree: false,
    });
    expect(strict.status).toBe('coverage_gap');
    expect(strict.coverageGap).toBe(true);
    expect(strict.exitCode).toBe(1);
    expect(strict.uncoveredSourceFiles).toContain('src/orphan.ts');
  });

  it('caps reverse importer traversal at 50 and marks truncated=true gracefully', () => {
    const { dir, rt } = initGitWorkspace();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'core.ts'), 'export const c = 1;\n', 'utf8');
    for (let i = 0; i < 55; i += 1) {
      fs.writeFileSync(
        path.join(dir, 'src', `mod-${String(i).padStart(2, '0')}.ts`),
        `import { c } from './core'; export const m${i} = c;\n`,
        'utf8'
      );
    }
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'base'], { cwd: dir, stdio: 'ignore' });

    fs.writeFileSync(path.join(dir, 'src', 'core.ts'), 'export const c = 2;\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'update core'], { cwd: dir, stdio: 'ignore' });

    const res = rt.runChangedImpactScan({ runId: 'impact-cap', baseRef: 'HEAD~1', includeWorkingTree: false });
    expect(res.importers).toHaveLength(50);
    expect(res.truncated).toBe(true);
    expect(res.exitCode).toBe(0);
    expect(rt.getLedger().verify().valid).toBe(true);
  });
});
