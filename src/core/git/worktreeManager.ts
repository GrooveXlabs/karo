import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const SAFE_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,47}$/;

export interface WorktreeInfo {
  slug: string;
  branch: string;
  worktreePath: string;
}

export class WorktreeManager {
  constructor(private readonly repoRoot: string) {}

  getRepoRoot(): string {
    return this.repoRoot;
  }

  private runGit(args: string[], cwd = this.repoRoot): string {
    return execFileSync('git', args, {
      cwd,
      shell: false,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  }

  private assertValidSlug(slug: string): void {
    if (!SAFE_SLUG_RE.test(slug)) {
      throw new Error(`Invalid worktree slug '${slug}'. Use 2-48 alphanumeric, '-' or '_' chars.`);
    }
  }

  isGitRepo(): boolean {
    try {
      this.runGit(['rev-parse', '--is-inside-work-tree']);
      return true;
    } catch {
      return false;
    }
  }

  hasCommits(): boolean {
    try {
      this.runGit(['rev-parse', '--verify', 'HEAD']);
      return true;
    } catch {
      return false;
    }
  }

  getModifiedFiles(): string[] {
    if (!this.isGitRepo()) return [];
    try {
      const out = this.runGit(['status', '--porcelain']);
      if (!out) return [];
      return out
        .split(/\r?\n/)
        .map((line) => line.slice(3).trim())
        .filter(Boolean);
    } catch {
      return [];
    }
  }

  /** Creates an isolated git worktree under .karo/worktrees/<slug> on branch karo/fix-<slug>. */
  createFixWorktree(slug: string): WorktreeInfo {
    this.assertValidSlug(slug);
    if (!this.isGitRepo()) {
      throw new Error('Target directory is not a Git repository.');
    }
    if (!this.hasCommits()) {
      throw new Error('Repository has no commits yet; create an initial commit before branching worktrees.');
    }
    const worktreesRoot = path.join(this.repoRoot, '.karo', 'worktrees');
    fs.mkdirSync(worktreesRoot, { recursive: true });
    const worktreePath = path.join(worktreesRoot, slug);
    const branch = `karo/fix-${slug}`;

    if (fs.existsSync(worktreePath)) {
      return { slug, branch, worktreePath };
    }

    this.runGit(['worktree', 'add', '-b', branch, worktreePath, 'HEAD']);
    return { slug, branch, worktreePath };
  }

  getWorktreePath(slug: string): string | null {
    if (!SAFE_SLUG_RE.test(slug)) {
      return null;
    }
    const worktreePath = path.join(this.repoRoot, '.karo', 'worktrees', slug);
    return fs.existsSync(worktreePath) ? worktreePath : null;
  }

  async withDetachedHeadWorktree<T>(fn: (baselineDir: string) => Promise<T>): Promise<T> {
    if (!this.isGitRepo() || !this.hasCommits()) {
      throw new Error('Target directory must be an initialized Git repository with commits for revert confirmation.');
    }
    const worktreesRoot = path.join(this.repoRoot, '.karo', 'worktrees');
    fs.mkdirSync(worktreesRoot, { recursive: true });
    const tempDir = path.join(worktreesRoot, `_baseline-${process.pid}-${Date.now()}`);
    this.runGit(['worktree', 'add', '--detach', tempDir, 'HEAD']);
    try {
      return await fn(tempDir);
    } finally {
      try {
        this.runGit(['worktree', 'remove', '--force', tempDir]);
      } catch {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    }
  }

  getDiff(slug: string): string {
    this.assertValidSlug(slug);
    const worktreePath = path.join(this.repoRoot, '.karo', 'worktrees', slug);
    if (!fs.existsSync(worktreePath)) {
      throw new Error(`Worktree not found for slug '${slug}'.`);
    }
    const status = this.runGit(['status', '--short'], worktreePath);
    const diff = this.runGit(['diff', 'HEAD'], worktreePath);
    return [status ? `# Status\n${status}` : '# Status\nClean working tree', diff ? `\n# Diff\n${diff}` : '']
      .filter(Boolean)
      .join('\n');
  }

  /** Returns true only when the worktree has uncommitted or staged changes relative to HEAD. */
  hasDiffChanges(slug: string): boolean {
    this.assertValidSlug(slug);
    const worktreePath = path.join(this.repoRoot, '.karo', 'worktrees', slug);
    if (!fs.existsSync(worktreePath)) {
      return false;
    }
    const status = this.runGit(['status', '--porcelain'], worktreePath);
    return status.length > 0;
  }

  discardFixWorktree(slug: string): void {
    this.assertValidSlug(slug);
    const worktreePath = path.join(this.repoRoot, '.karo', 'worktrees', slug);
    const branch = `karo/fix-${slug}`;
    if (fs.existsSync(worktreePath)) {
      this.runGit(['worktree', 'remove', '--force', worktreePath]);
    }
    try {
      this.runGit(['branch', '-D', branch]);
    } catch {
      // Branch may already be removed
    }
  }
}
