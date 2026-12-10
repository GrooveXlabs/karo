import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import { createLogger } from '@core/logging/logger';
import { KaroError } from '@errors/codes';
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
    expect(res.ignoredFiles).toEqual([]);
    expect(res.importers).toEqual([]);
    expect(res.affectedEndpoints).toEqual([]);
    expect(res.targetedTests).toEqual([]);
    expect(res.uncoveredSourceFiles).toEqual([]);
    expect(res.truncated).toBe(false);
    expect(res.coverageGap).toBe(false);
    expect(res.impactMeta.importerCount).toBe(0);
    expect(res.impactMeta.changedFiles).toEqual([]);
    expect(res.impactMeta.affectedEndpoints).toEqual([]);
    expect(res.impactMeta.targetedTests).toEqual([]);
    expect(res.impactMeta.truncated).toBe(false);
    expect(fs.existsSync(path.join(dir, '.karo', 'impact', 'impact-empty.json'))).toBe(true);
    expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('runId=impact-empty status=nothing_changed baseRef=HEAD');
  });

  it('walks cyclic & barrel index imports, honors includeWorkingTree, skips non-code/test diffs, handles submodules, and validates unsafe refs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-impact-edge-'));
    tempDirs.push(dir);
    execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });

    const logs: string[] = [];
    const rt = new KaroRuntime(dir, { logger: createLogger({ component: 'impact', sink: (l) => logs.push(l) }) });

    fs.mkdirSync(path.join(dir, 'src', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'test'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'pkg', 'index.ts'), "import { b } from '../b'; app.get('/api/z-end', () => {}); app.get('/api/a-end', () => {}); export const p = b;\n", 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'b.ts'), "import { p } from './pkg'; export const b = () => typeof p;\n", 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'entry.ts'), "import { p } from './pkg'; export const e = p;\n", 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'CamelMod.ts'), 'export const cm = 1;\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'ImpOnly.ts'), 'export const io = 1;\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'test', 'custom.test.ts'), "import { io } from '../src/ImpOnly'; export const ok = typeof io === 'number';\n", 'utf8');
    fs.writeFileSync(path.join(dir, 'test', 'camelmod.test.ts'), 'export const c = true;\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'README.md'), '# hello\n', 'utf8');
    execFileSync('git', ['add', 'src', 'test', 'README.md'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });
    // Seed genuine gitlink submodule entry (160000) cleanly with zero network via commit OID
    const subOid1 = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8', shell: false }).trim();
    execFileSync('git', ['update-index', '--add', '--cacheinfo', `160000,${subOid1},vendor-sub`], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'seed submodule'], { cwd: dir, stdio: 'ignore' });
    const subOid2 = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8', shell: false }).trim();

    // Edit ONLY test + README.md and commit -> strict mode has zero uncovered source files (tests-only + markdown skipped)
    fs.writeFileSync(path.join(dir, 'test', 'custom.test.ts'), "import { io } from '../src/ImpOnly'; export const ok = io > 0;\n", 'utf8');
    fs.writeFileSync(path.join(dir, 'README.md'), '# updated\n', 'utf8');
    execFileSync('git', ['add', 'test/custom.test.ts', 'README.md'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'tests and docs only'], { cwd: dir, stdio: 'ignore' });

    const testOnlyStrict = rt.runChangedImpactScan({ runId: 'impact-tests-only', baseRef: 'HEAD~1', strict: true, includeWorkingTree: false });
    expect(testOnlyStrict.status).toBe('impact_computed');
    expect(testOnlyStrict.coverageGap).toBe(false);
    expect(testOnlyStrict.targetedTests).toContain('test/custom.test.ts');
    expect(testOnlyStrict.uncoveredSourceFiles).toEqual([]);
    expect(logs.some((l) => l.includes('scan.changed.completed') && l.includes('impact_computed') && l.includes('"changedCount":2') && l.includes('"importersCount":0') && l.includes('"coverageGap":false'))).toBe(true);

    // Stem-only match (CamelMod.ts <-> test/camelmod.test.ts) & import-only match (ImpOnly.ts <- test/custom.test.ts) both pass strict coverage
    fs.writeFileSync(path.join(dir, 'src', 'CamelMod.ts'), 'export const cm = 2;\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'src', 'ImpOnly.ts'), 'export const io = 2;\n', 'utf8');
    execFileSync('git', ['add', 'src/CamelMod.ts', 'src/ImpOnly.ts'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'stem and import covered changes'], { cwd: dir, stdio: 'ignore' });
    const coveredMixed = rt.runChangedImpactScan({ runId: 'impact-mixed-cov', baseRef: 'HEAD~1', strict: true, includeWorkingTree: false });
    expect(coveredMixed.status).toBe('impact_computed');
    expect(coveredMixed.coverageGap).toBe(false);
    expect(coveredMixed.targetedTests).toEqual(['test/camelmod.test.ts', 'test/custom.test.ts']);
    expect(coveredMixed.uncoveredSourceFiles).toEqual([]);

    // Working-tree dirty change visible when includeWorkingTree is defaulted (true) and ignored when false; barrel + cycle + endpoints + full impactMeta
    fs.writeFileSync(path.join(dir, 'src', 'b.ts'), "import { p } from './pkg'; export const b = () => typeof p + 'dirty';\n", 'utf8');
    const wtScan = rt.runChangedImpactScan({ runId: 'impact/dirty/id', baseRef: 'HEAD', strict: true });
    expect(wtScan.status).toBe('coverage_gap');
    expect(wtScan.importers).toEqual(['src/pkg/index.ts', 'src/entry.ts']);
    expect(wtScan.affectedEndpoints).toEqual(['/api/a-end', '/api/z-end']);
    expect(wtScan.coverageGap).toBe(true);
    expect(wtScan.impactMeta).toEqual({
      baseRef: 'HEAD',
      changedFiles: ['src/b.ts'],
      affectedEndpoints: ['/api/a-end', '/api/z-end'],
      targetedTests: [],
      importerCount: 2,
      truncated: false,
      scannedAt: wtScan.scannedAt,
    });
    expect(fs.readFileSync(rt.getLedger().getPath(), 'utf8')).toContain('"decision":"info"');

    const headOnlyClean = rt.runChangedImpactScan({ baseRef: 'HEAD', includeWorkingTree: false });
    expect(headOnlyClean.runId).toMatch(/^impact-\d+$/);
    expect(headOnlyClean.status).toBe('nothing_changed');
    expect(fs.existsSync(path.join(dir, '.karo', 'impact', `${headOnlyClean.runId}.json`))).toBe(true);

    // Oversized source (>512 KiB) does not read imports cleanly; committed binary & gitlink submodule ignored reasons checked (plus impactMeta.changedFiles when nothing_changed)
    fs.writeFileSync(path.join(dir, 'src', 'big.ts'), `import './b';\n// ${'X'.repeat(530 * 1024)}\n`, 'utf8');
    fs.writeFileSync(path.join(dir, 'app.exe'), 'MZ', 'utf8');
    execFileSync('git', ['add', 'src/big.ts', 'app.exe'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['update-index', '--cacheinfo', `160000,${subOid2},vendor-sub`], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'big binary and sub bump'], { cwd: dir, stdio: 'ignore' });
    const bigScan = rt.runChangedImpactScan({ baseRef: 'HEAD~1', includeWorkingTree: false });
    expect(bigScan.ignoredFiles.some((i) => i.path === 'app.exe' && i.reason.includes('.exe'))).toBe(true);
    expect(bigScan.ignoredFiles.some((i) => i.path === 'vendor-sub' && i.reason === 'git submodule skipped safely')).toBe(true);

    // Binary-only commit -> nothing_changed preserves changedFiles path list in impactMeta
    fs.writeFileSync(path.join(dir, 'only.png'), 'PNG', 'utf8');
    execFileSync('git', ['add', 'only.png'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'binary only'], { cwd: dir, stdio: 'ignore' });
    const binOnly = rt.runChangedImpactScan({ baseRef: 'HEAD~1', includeWorkingTree: false });
    expect(binOnly.status).toBe('nothing_changed');
    expect(binOnly.impactMeta.changedFiles).toEqual(['only.png']);

    // Unsafe git ref contracts (-flag and invalid char both throw KARO_CONFIG_INVALID_GIT_REF with config class)
    for (const badRef of ['-HEAD', 'main;rm']) {
      try {
        rt.runChangedImpactScan({ baseRef: badRef });
        throw new Error('expected invalid ref');
      } catch (err) {
        const k = err as KaroError;
        expect(k.code).toBe('KARO_CONFIG_INVALID_GIT_REF');
        expect(k.errorClass).toBe('config');
        expect(k.why).toContain('alphanumeric');
        expect(k.fix).toContain('--changed main');
      }
    }
    try {
      rt.runChangedImpactScan({ baseRef: 'nonexistent-branch-ref-xyz' });
      throw new Error('expected git diff failure');
    } catch (err) {
      const k = err as KaroError;
      expect(k.code).toBe('KARO_TOOL_GIT_DIFF_FAILED');
      expect(k.errorClass).toBe('tool');
      expect(k.fix).toContain('git rev-parse');
    }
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

    // Deleted file & dist/ ignored & unsafe ref validation
    fs.rmSync(path.join(dir, 'src', 'mod-00.ts'));
    fs.mkdirSync(path.join(dir, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'dist', 'bundle.js'), 'built', 'utf8');
    execFileSync('git', ['add', '-A'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'delete and dist'], { cwd: dir, stdio: 'ignore' });

    const delRes = rt.runChangedImpactScan({ runId: 'impact-del', baseRef: 'HEAD~1', includeWorkingTree: false });
    expect(delRes.ignoredFiles.some((f) => f.reason === 'deleted file')).toBe(true);
    expect(delRes.ignoredFiles.some((f) => f.path === 'dist/bundle.js')).toBe(true);
    expect(() => rt.runChangedImpactScan({ baseRef: '--exec=bad' })).toThrow(/Unsafe or invalid git base reference/i);
    expect(() => rt.runChangedImpactScan({ baseRef: 'nonexistent-branch-ref-xyz' })).toThrow(/Failed to compute git diff/i);
  });
});
