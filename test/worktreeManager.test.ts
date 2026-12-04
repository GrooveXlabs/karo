import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { WorktreeManager } from '@core/git/worktreeManager';

describe('WorktreeManager', () => {
  it('creates isolated fix worktree, reports diff, and discards cleanly', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-wt-'));
    try {
      execFileSync('git', ['init', '-b', 'main'], { cwd: tmp });
      execFileSync('git', ['config', 'user.email', 'test@bhaaratxa.com'], { cwd: tmp });
      execFileSync('git', ['config', 'user.name', 'Karo Test'], { cwd: tmp });
      fs.writeFileSync(path.join(tmp, 'app.ts'), 'export const ok = true;\n', 'utf8');
      execFileSync('git', ['add', '.'], { cwd: tmp });
      execFileSync('git', ['commit', '-m', 'init'], { cwd: tmp });

      const mgr = new WorktreeManager(tmp);
      const info = mgr.createFixWorktree('fix-01');
      expect(info.branch).toBe('karo/fix-fix-01');
      expect(fs.existsSync(info.worktreePath)).toBe(true);

      fs.writeFileSync(path.join(info.worktreePath, 'app.ts'), 'export const ok = false;\n', 'utf8');
      const diff = mgr.getDiff('fix-01');
      expect(diff).toContain('-export const ok = true;');
      expect(diff).toContain('+export const ok = false;');

      // main remains untouched
      expect(fs.readFileSync(path.join(tmp, 'app.ts'), 'utf8')).toContain('ok = true');

      mgr.discardFixWorktree('fix-01');
      expect(fs.existsSync(info.worktreePath)).toBe(false);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
